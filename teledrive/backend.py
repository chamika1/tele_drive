"""Telegram transport using only the selected private, creator-owned channel."""
import io
from .crypto import MAX_BLOCK, MAX_INDEX, VaultError

INDEX_TAG = "TELEDRIVE_INDEX_V1"
BLOCK_TAG = "TELEDRIVE_BLOCK_V1"
MAX_INDEX_WIRE = MAX_INDEX + 48


class TelegramBackend:
    def __init__(self, client, entity):
        self.client = client
        self.entity = entity
        self.channel_id = entity.channel_id

    @classmethod
    async def connect(cls, client, channel_id, access_hash):
        from telethon.tl.types import InputPeerChannel
        peer = InputPeerChannel(channel_id, access_hash)
        backend = cls(client, peer)
        await backend.ensure_private()
        return backend

    async def ensure_private(self):
        # Revalidate identity, privacy and ownership, not just cached login state.
        entity = await self.client.get_entity(self.entity)
        if (getattr(entity, "id", None) != self.channel_id
                or not getattr(entity, "broadcast", False) or not getattr(entity, "creator", False)
                or getattr(entity, "username", None)
                or any(getattr(u, "active", False) for u in (getattr(entity, "usernames", None) or []))):
            raise VaultError("Vault access stopped: channel must remain private and owned by you.")

    async def _get_document(self, message, tag, limit):
        if (message is None or message.message != tag or message.document is None
                or not 0 < message.document.size <= limit):
            raise VaultError("Missing, invalid, or oversized Telegram object.")
        data = await self.client.download_media(message, file=bytes)
        if not isinstance(data, bytes) or len(data) != message.document.size:
            raise VaultError("Telegram download was incomplete.")
        return data

    async def latest_index(self):
        await self.ensure_private()
        # Scan descending history rather than relying on Telegram search indexing.
        # Usually the first matching message is the latest successful transaction.
        async for message in self.client.iter_messages(self.entity):
            if message.message == INDEX_TAG:
                return message.id, await self._get_document(message, INDEX_TAG, MAX_INDEX_WIRE)
        return None

    async def _put(self, data, tag, name, progress=None):
        await self.ensure_private()
        stream = io.BytesIO(data)
        stream.name = name
        options = {"progress_callback": progress} if progress is not None else {}
        message = await self.client.send_file(self.entity, stream, caption=tag,
                                              force_document=True, **options)
        if type(getattr(message, "id", None)) is not int or message.id <= 0:
            raise VaultError("Telegram did not confirm the upload.")
        return message.id

    async def put_index(self, data):
        return await self._put(data, INDEX_TAG, "index.tdv")

    async def put_block(self, data):
        return await self._put(data, BLOCK_TAG, "block.tdv")

    async def put_block_with_progress(self, data, progress):
        return await self._put(data, BLOCK_TAG, "block.tdv", progress)

    async def get_block(self, message_id):
        message = await self.client.get_messages(self.entity, ids=message_id)
        return await self._get_document(message, BLOCK_TAG, MAX_BLOCK)


def make_client(api_id, api_hash, session=""):
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    # Honor Telegram's flood limits. Long waits surface an error to the user.
    return TelegramClient(StringSession(session), api_id, api_hash, flood_sleep_threshold=30)


async def open_account(config):
    client = make_client(config["api_id"], config["api_hash"], config["session"])
    try:
        await client.connect()
        if not await client.is_user_authorized():
            raise VaultError("Telegram session expired. Reconnect using the setup recovery option.")
        account = await client.get_me()
        if account.id != config["user_id"]:
            raise VaultError("Telegram account does not match the saved configuration.")
        backend = await TelegramBackend.connect(client, config["channel_id"], config["access_hash"])
        return client, backend
    except BaseException:
        await client.disconnect()
        raise
