ALTER TABLE security_event
    ADD INDEX idx_event_time_id (event_time, event_id),
    ADD INDEX idx_device_event_time (device_id, event_time, event_id),
    ALGORITHM=INPLACE, LOCK=NONE;
