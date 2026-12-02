CREATE TABLE IF NOT EXISTS response_executions (
    decision_id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    incident_id BIGINT UNSIGNED NOT NULL,
    execution_id CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
    phase ENUM('claimed','active','recovered','failed','uncertain') NOT NULL,
    created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    result JSON NOT NULL,
    CONSTRAINT fk_response_decision FOREIGN KEY (decision_id, incident_id)
       REFERENCES incident_decisions(id, incident_id) ON DELETE RESTRICT,
    KEY idx_response_phase (phase, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
