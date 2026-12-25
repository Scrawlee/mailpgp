from typing import Literal, final

@final
class Request:
    @property
    def url(self) -> str: ...
    @property
    def accept(self) -> str: ...

@final
class Key:
    def seal(self, message: bytes) -> bytes: ...

@final
class Directory:
    def __new__(cls, dns_server: str | None, key_server: str | None) -> Directory: ...
    def next(
        self, address: str
    ) -> Request | Key | Literal["not-proton", "no-key", "lookup-failed"]: ...
    def answer(
        self, request: Request, status: int | None = None, body: bytes | None = None
    ) -> None: ...
