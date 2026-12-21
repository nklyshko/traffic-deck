from traffic.v1 import common_pb2 as _common_pb2
from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class CaptureMode(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    CAPTURE_MODE_UNSPECIFIED: _ClassVar[CaptureMode]
    CAPTURE_MODE_STREAMING_LIVE: _ClassVar[CaptureMode]
    CAPTURE_MODE_BATCH_ON_CLOSE: _ClassVar[CaptureMode]
CAPTURE_MODE_UNSPECIFIED: CaptureMode
CAPTURE_MODE_STREAMING_LIVE: CaptureMode
CAPTURE_MODE_BATCH_ON_CLOSE: CaptureMode

class SessionHandle(_message.Message):
    __slots__ = ("session_id", "max_chunk_bytes")
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    MAX_CHUNK_BYTES_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    max_chunk_bytes: int
    def __init__(self, session_id: _Optional[str] = ..., max_chunk_bytes: _Optional[int] = ...) -> None: ...

class CaptureBegin(_message.Message):
    __slots__ = ("label", "source", "metadata", "mode", "shape")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    LABEL_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    MODE_FIELD_NUMBER: _ClassVar[int]
    SHAPE_FIELD_NUMBER: _ClassVar[int]
    label: str
    source: str
    metadata: _containers.ScalarMap[str, str]
    mode: CaptureMode
    shape: _common_pb2.SourceShape
    def __init__(self, label: _Optional[str] = ..., source: _Optional[str] = ..., metadata: _Optional[_Mapping[str, str]] = ..., mode: _Optional[_Union[CaptureMode, str]] = ..., shape: _Optional[_Union[_common_pb2.SourceShape, str]] = ...) -> None: ...

class CaptureData(_message.Message):
    __slots__ = ("kind", "payload")
    KIND_FIELD_NUMBER: _ClassVar[int]
    PAYLOAD_FIELD_NUMBER: _ClassVar[int]
    kind: _common_pb2.FileKind
    payload: bytes
    def __init__(self, kind: _Optional[_Union[_common_pb2.FileKind, str]] = ..., payload: _Optional[bytes] = ...) -> None: ...

class CaptureEnd(_message.Message):
    __slots__ = ("metadata",)
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    METADATA_FIELD_NUMBER: _ClassVar[int]
    metadata: _containers.ScalarMap[str, str]
    def __init__(self, metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class CaptureRequest(_message.Message):
    __slots__ = ("begin", "data", "end", "batch")
    BEGIN_FIELD_NUMBER: _ClassVar[int]
    DATA_FIELD_NUMBER: _ClassVar[int]
    END_FIELD_NUMBER: _ClassVar[int]
    BATCH_FIELD_NUMBER: _ClassVar[int]
    begin: CaptureBegin
    data: CaptureData
    end: CaptureEnd
    batch: FlowBatch
    def __init__(self, begin: _Optional[_Union[CaptureBegin, _Mapping]] = ..., data: _Optional[_Union[CaptureData, _Mapping]] = ..., end: _Optional[_Union[CaptureEnd, _Mapping]] = ..., batch: _Optional[_Union[FlowBatch, _Mapping]] = ...) -> None: ...

class CaptureResponse(_message.Message):
    __slots__ = ("opened", "closed")
    OPENED_FIELD_NUMBER: _ClassVar[int]
    CLOSED_FIELD_NUMBER: _ClassVar[int]
    opened: SessionHandle
    closed: SessionSummary
    def __init__(self, opened: _Optional[_Union[SessionHandle, _Mapping]] = ..., closed: _Optional[_Union[SessionSummary, _Mapping]] = ...) -> None: ...

class FlowBatch(_message.Message):
    __slots__ = ("flows", "messages", "closed_flow_ids")
    FLOWS_FIELD_NUMBER: _ClassVar[int]
    MESSAGES_FIELD_NUMBER: _ClassVar[int]
    CLOSED_FLOW_IDS_FIELD_NUMBER: _ClassVar[int]
    flows: _containers.RepeatedCompositeFieldContainer[_common_pb2.Flow]
    messages: _containers.RepeatedCompositeFieldContainer[_common_pb2.Message]
    closed_flow_ids: _containers.RepeatedScalarFieldContainer[str]
    def __init__(self, flows: _Optional[_Iterable[_Union[_common_pb2.Flow, _Mapping]]] = ..., messages: _Optional[_Iterable[_Union[_common_pb2.Message, _Mapping]]] = ..., closed_flow_ids: _Optional[_Iterable[str]] = ...) -> None: ...

class CloseSessionRequest(_message.Message):
    __slots__ = ("session_id", "metadata")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    SESSION_ID_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    session_id: str
    metadata: _containers.ScalarMap[str, str]
    def __init__(self, session_id: _Optional[str] = ..., metadata: _Optional[_Mapping[str, str]] = ...) -> None: ...

class SessionSummary(_message.Message):
    __slots__ = ("session",)
    SESSION_FIELD_NUMBER: _ClassVar[int]
    session: _common_pb2.Session
    def __init__(self, session: _Optional[_Union[_common_pb2.Session, _Mapping]] = ...) -> None: ...
