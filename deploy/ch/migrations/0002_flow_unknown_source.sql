-- A sensitive value seen at a sink whose origin the session has not seen is recorded as an unknown-source
-- flow (edge_kind 3). Extending an Enum8 with a new value is a metadata-only change.
ALTER TABLE tw.flow_events MODIFY COLUMN edge_kind Enum8('exact'=1,'shingle'=2,'unknown_source'=3);
