from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class DecoderTransport(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DECODER_TRANSPORT_UNSPECIFIED: _ClassVar[DecoderTransport]
    DECODER_TRANSPORT_WS: _ClassVar[DecoderTransport]
    DECODER_TRANSPORT_TCP: _ClassVar[DecoderTransport]

class DecoderMatchMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    DECODER_MATCH_MODE_UNSPECIFIED: _ClassVar[DecoderMatchMode]
    DECODER_MATCH_MODE_ALL: _ClassVar[DecoderMatchMode]
    DECODER_MATCH_MODE_ANY: _ClassVar[DecoderMatchMode]
DECODER_TRANSPORT_UNSPECIFIED: DecoderTransport
DECODER_TRANSPORT_WS: DecoderTransport
DECODER_TRANSPORT_TCP: DecoderTransport
DECODER_MATCH_MODE_UNSPECIFIED: DecoderMatchMode
DECODER_MATCH_MODE_ALL: DecoderMatchMode
DECODER_MATCH_MODE_ANY: DecoderMatchMode

class DecoderEmpty(_message.Message):
    __slots__ = ()
    def __init__(self) -> None: ...

class DecoderName(_message.Message):
    __slots__ = ("name", "source")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    name: str
    source: str
    def __init__(self, name: _Optional[str] = ..., source: _Optional[str] = ...) -> None: ...

class DecoderConnMeta(_message.Message):
    __slots__ = ("transport", "names", "server_ip", "server_port", "client_addr", "path", "first_client_bytes")
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    NAMES_FIELD_NUMBER: _ClassVar[int]
    SERVER_IP_FIELD_NUMBER: _ClassVar[int]
    SERVER_PORT_FIELD_NUMBER: _ClassVar[int]
    CLIENT_ADDR_FIELD_NUMBER: _ClassVar[int]
    PATH_FIELD_NUMBER: _ClassVar[int]
    FIRST_CLIENT_BYTES_FIELD_NUMBER: _ClassVar[int]
    transport: DecoderTransport
    names: _containers.RepeatedCompositeFieldContainer[DecoderName]
    server_ip: str
    server_port: int
    client_addr: str
    path: str
    first_client_bytes: bytes
    def __init__(self, transport: _Optional[_Union[DecoderTransport, str]] = ..., names: _Optional[_Iterable[_Union[DecoderName, _Mapping]]] = ..., server_ip: _Optional[str] = ..., server_port: _Optional[int] = ..., client_addr: _Optional[str] = ..., path: _Optional[str] = ..., first_client_bytes: _Optional[bytes] = ...) -> None: ...

class DecoderPrefix(_message.Message):
    __slots__ = ("offset", "magic", "mask")
    OFFSET_FIELD_NUMBER: _ClassVar[int]
    MAGIC_FIELD_NUMBER: _ClassVar[int]
    MASK_FIELD_NUMBER: _ClassVar[int]
    offset: int
    magic: bytes
    mask: bytes
    def __init__(self, offset: _Optional[int] = ..., magic: _Optional[bytes] = ..., mask: _Optional[bytes] = ...) -> None: ...

class DecoderRegistration(_message.Message):
    __slots__ = ("name", "transport")
    NAME_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    name: str
    transport: DecoderTransport
    def __init__(self, name: _Optional[str] = ..., transport: _Optional[_Union[DecoderTransport, str]] = ...) -> None: ...

class DecoderMatchRules(_message.Message):
    __slots__ = ("combine", "host", "ip_prefix", "prefix", "path_prefix", "port", "needs_rpc", "peek_bytes")
    COMBINE_FIELD_NUMBER: _ClassVar[int]
    HOST_FIELD_NUMBER: _ClassVar[int]
    IP_PREFIX_FIELD_NUMBER: _ClassVar[int]
    PREFIX_FIELD_NUMBER: _ClassVar[int]
    PATH_PREFIX_FIELD_NUMBER: _ClassVar[int]
    PORT_FIELD_NUMBER: _ClassVar[int]
    NEEDS_RPC_FIELD_NUMBER: _ClassVar[int]
    PEEK_BYTES_FIELD_NUMBER: _ClassVar[int]
    combine: DecoderMatchMode
    host: _containers.RepeatedScalarFieldContainer[str]
    ip_prefix: _containers.RepeatedScalarFieldContainer[str]
    prefix: _containers.RepeatedCompositeFieldContainer[DecoderPrefix]
    path_prefix: _containers.RepeatedScalarFieldContainer[str]
    port: _containers.RepeatedScalarFieldContainer[int]
    needs_rpc: bool
    peek_bytes: int
    def __init__(self, combine: _Optional[_Union[DecoderMatchMode, str]] = ..., host: _Optional[_Iterable[str]] = ..., ip_prefix: _Optional[_Iterable[str]] = ..., prefix: _Optional[_Iterable[_Union[DecoderPrefix, _Mapping]]] = ..., path_prefix: _Optional[_Iterable[str]] = ..., port: _Optional[_Iterable[int]] = ..., needs_rpc: bool = ..., peek_bytes: _Optional[int] = ...) -> None: ...

class DecoderDescriptor(_message.Message):
    __slots__ = ("name", "transport", "match", "ws_frames", "source")
    NAME_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    MATCH_FIELD_NUMBER: _ClassVar[int]
    WS_FRAMES_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    name: str
    transport: DecoderTransport
    match: _containers.RepeatedCompositeFieldContainer[DecoderMatchRules]
    ws_frames: _containers.RepeatedScalarFieldContainer[str]
    source: str
    def __init__(self, name: _Optional[str] = ..., transport: _Optional[_Union[DecoderTransport, str]] = ..., match: _Optional[_Iterable[_Union[DecoderMatchRules, _Mapping]]] = ..., ws_frames: _Optional[_Iterable[str]] = ..., source: _Optional[str] = ...) -> None: ...

class DecoderDiagnostic(_message.Message):
    __slots__ = ("source", "name", "error", "transport")
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    NAME_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    source: str
    name: str
    error: str
    transport: DecoderTransport
    def __init__(self, source: _Optional[str] = ..., name: _Optional[str] = ..., error: _Optional[str] = ..., transport: _Optional[_Union[DecoderTransport, str]] = ...) -> None: ...

class DecoderList(_message.Message):
    __slots__ = ("api_version", "decoders", "diagnostics", "version", "running", "status")
    API_VERSION_FIELD_NUMBER: _ClassVar[int]
    DECODERS_FIELD_NUMBER: _ClassVar[int]
    DIAGNOSTICS_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    RUNNING_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    api_version: int
    decoders: _containers.RepeatedCompositeFieldContainer[DecoderDescriptor]
    diagnostics: _containers.RepeatedCompositeFieldContainer[DecoderDiagnostic]
    version: str
    running: bool
    status: str
    def __init__(self, api_version: _Optional[int] = ..., decoders: _Optional[_Iterable[_Union[DecoderDescriptor, _Mapping]]] = ..., diagnostics: _Optional[_Iterable[_Union[DecoderDiagnostic, _Mapping]]] = ..., version: _Optional[str] = ..., running: bool = ..., status: _Optional[str] = ...) -> None: ...

class DecoderMatchRequest(_message.Message):
    __slots__ = ("decoder", "conn")
    DECODER_FIELD_NUMBER: _ClassVar[int]
    CONN_FIELD_NUMBER: _ClassVar[int]
    decoder: str
    conn: DecoderConnMeta
    def __init__(self, decoder: _Optional[str] = ..., conn: _Optional[_Union[DecoderConnMeta, _Mapping]] = ...) -> None: ...

class DecoderMatchResponse(_message.Message):
    __slots__ = ("matches", "error")
    MATCHES_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    matches: bool
    error: str
    def __init__(self, matches: bool = ..., error: _Optional[str] = ...) -> None: ...

class DecoderOpen(_message.Message):
    __slots__ = ("conn_id", "decoder", "conn")
    CONN_ID_FIELD_NUMBER: _ClassVar[int]
    DECODER_FIELD_NUMBER: _ClassVar[int]
    CONN_FIELD_NUMBER: _ClassVar[int]
    conn_id: str
    decoder: str
    conn: DecoderConnMeta
    def __init__(self, conn_id: _Optional[str] = ..., decoder: _Optional[str] = ..., conn: _Optional[_Union[DecoderConnMeta, _Mapping]] = ...) -> None: ...

class DecoderChunk(_message.Message):
    __slots__ = ("conn_id", "seq", "from_client", "data", "ts_unix_micros", "ws_frame")
    CONN_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    FROM_CLIENT_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    TS_UNIX_MICROS_FIELD_NUMBER: _ClassVar[int]
    WS_FRAME_FIELD_NUMBER: _ClassVar[int]
    conn_id: str
    seq: int
    from_client: bool
    data: bytes
    ts_unix_micros: int
    ws_frame: str
    def __init__(self, conn_id: _Optional[str] = ..., seq: _Optional[int] = ..., from_client: bool = ..., data: _Optional[bytes] = ..., ts_unix_micros: _Optional[int] = ..., ws_frame: _Optional[str] = ...) -> None: ...

class DecoderClose(_message.Message):
    __slots__ = ("conn_id", "seq")
    CONN_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    conn_id: str
    seq: int
    def __init__(self, conn_id: _Optional[str] = ..., seq: _Optional[int] = ...) -> None: ...

class DecodeRequest(_message.Message):
    __slots__ = ("open", "chunk", "close")
    OPEN_FIELD_NUMBER: _ClassVar[int]
    CHUNK_FIELD_NUMBER: _ClassVar[int]
    CLOSE_FIELD_NUMBER: _ClassVar[int]
    open: DecoderOpen
    chunk: DecoderChunk
    close: DecoderClose
    def __init__(self, open: _Optional[_Union[DecoderOpen, _Mapping]] = ..., chunk: _Optional[_Union[DecoderChunk, _Mapping]] = ..., close: _Optional[_Union[DecoderClose, _Mapping]] = ...) -> None: ...

class DecoderMessage(_message.Message):
    __slots__ = ("from_client", "payload", "content_type", "ts_unix_micros", "fields", "raw")
    class FieldsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    FROM_CLIENT_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    CONTENT_TYPE_FIELD_NUMBER: _ClassVar[int]
    TS_UNIX_MICROS_FIELD_NUMBER: _ClassVar[int]
    FIELDS_FIELD_NUMBER: _ClassVar[int]
    RAW_FIELD_NUMBER: _ClassVar[int]
    from_client: bool
    payload: bytes
    content_type: str
    ts_unix_micros: int
    fields: _containers.ScalarMap[str, str]
    raw: bytes
    def __init__(self, from_client: bool = ..., payload: _Optional[bytes] = ..., content_type: _Optional[str] = ..., ts_unix_micros: _Optional[int] = ..., fields: _Optional[_Mapping[str, str]] = ..., raw: _Optional[bytes] = ...) -> None: ...

class DecodeResponse(_message.Message):
    __slots__ = ("conn_id", "seq", "messages", "error")
    CONN_ID_FIELD_NUMBER: _ClassVar[int]
    SEQ_FIELD_NUMBER: _ClassVar[int]
    MESSAGES_FIELD_NUMBER: _ClassVar[int]
    ERROR_FIELD_NUMBER: _ClassVar[int]
    conn_id: str
    seq: int
    messages: _containers.RepeatedCompositeFieldContainer[DecoderMessage]
    error: str
    def __init__(self, conn_id: _Optional[str] = ..., seq: _Optional[int] = ..., messages: _Optional[_Iterable[_Union[DecoderMessage, _Mapping]]] = ..., error: _Optional[str] = ...) -> None: ...

class DecoderReloadResponse(_message.Message):
    __slots__ = ("list", "stale")
    LIST_FIELD_NUMBER: _ClassVar[int]
    STALE_FIELD_NUMBER: _ClassVar[int]
    list: DecoderList
    stale: _containers.RepeatedCompositeFieldContainer[DecoderRegistration]
    def __init__(self, list: _Optional[_Union[DecoderList, _Mapping]] = ..., stale: _Optional[_Iterable[_Union[DecoderRegistration, _Mapping]]] = ...) -> None: ...

class ReloadDecodersRequest(_message.Message):
    __slots__ = ("restart", "version", "activate")
    RESTART_FIELD_NUMBER: _ClassVar[int]
    VERSION_FIELD_NUMBER: _ClassVar[int]
    ACTIVATE_FIELD_NUMBER: _ClassVar[int]
    restart: bool
    version: str
    activate: bool
    def __init__(self, restart: bool = ..., version: _Optional[str] = ..., activate: bool = ...) -> None: ...
