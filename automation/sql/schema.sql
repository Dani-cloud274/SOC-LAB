-- SOC-LAB: esquema final exportado el 2026-12-02; sin filas ni usuarios.
-- Se han retirado los contadores AUTO_INCREMENT de las tablas exportadas.
-- Referencia para una base nueva y vacia; no ejecutar sobre la base operativa.

/*M!999999\- enable the sandbox mode */ 

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*M!100616 SET @OLD_NOTE_VERBOSITY=@@NOTE_VERBOSITY, NOTE_VERBOSITY=0 */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `incidents` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `manager_name` varchar(128) NOT NULL,
  `event_id` varchar(64) NOT NULL,
  `event_time` datetime(3) NOT NULL,
  `agent_id` varchar(16) NOT NULL,
  `agent_name` varchar(128) NOT NULL,
  `agent_ip` varchar(45) DEFAULT NULL,
  `rule_id` varchar(16) NOT NULL,
  `rule_level` tinyint(3) unsigned NOT NULL,
  `description` text NOT NULL,
  `file_path` text DEFAULT NULL,
  `event_type` varchar(32) DEFAULT NULL,
  `raw_alert` longtext NOT NULL CHECK (json_valid(`raw_alert`)),
  `status` varchar(24) NOT NULL DEFAULT 'pending',
  `received_at` timestamp(3) NOT NULL DEFAULT current_timestamp(3),
  `last_received_at` timestamp(3) NOT NULL DEFAULT current_timestamp(3),
  `delivery_count` int(10) unsigned NOT NULL DEFAULT 1,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_manager_event` (`manager_name`,`event_id`),
  KEY `idx_status_time` (`status`,`event_time`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `incident_decisions` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `incident_id` bigint(20) unsigned NOT NULL,
  `decision` enum('approved','rejected') NOT NULL,
  `action_code` varchar(40) NOT NULL,
  `target_agent_id` varchar(16) NOT NULL,
  `target_ip` varchar(45) NOT NULL,
  `duration_seconds` smallint(5) unsigned NOT NULL DEFAULT 60,
  `analyst` varchar(128) NOT NULL,
  `reason` varchar(1000) NOT NULL,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `expires_at` datetime(3) DEFAULT NULL,
  `consumed_at` datetime(3) DEFAULT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_incident_action` (`incident_id`,`action_code`),
  UNIQUE KEY `uq_decision_incident` (`id`,`incident_id`),
  KEY `idx_decision_expiry` (`decision`,`consumed_at`,`expires_at`),
  CONSTRAINT `fk_decision_incident` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`),
  CONSTRAINT `chk_decision_action` CHECK (`action_code` = 'isolate_endpoint'),
  CONSTRAINT `chk_decision_target` CHECK (`target_agent_id` = '001' and `target_ip` = '192.168.56.20' and `duration_seconds` = 60),
  CONSTRAINT `chk_decision_analyst` CHECK (char_length(trim(`analyst`)) >= 1),
  CONSTRAINT `chk_decision_reason` CHECK (char_length(trim(`reason`)) >= 5),
  CONSTRAINT `chk_decision_expiry` CHECK (`decision` = 'approved' and `expires_at` is not null and `expires_at` > `created_at` and `expires_at` <= `created_at` + interval 5 minute or `decision` = 'rejected' and `expires_at` is null and `consumed_at` is null),
  CONSTRAINT `chk_decision_consumption` CHECK (`consumed_at` is null or `decision` = 'approved' and `consumed_at` >= `created_at` and `consumed_at` <= `expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `incident_timeline` (
  `id` bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  `incident_id` bigint(20) unsigned NOT NULL,
  `decision_id` bigint(20) unsigned DEFAULT NULL,
  `event_type` varchar(40) NOT NULL,
  `actor` varchar(128) NOT NULL,
  `details` longtext NOT NULL CHECK (json_valid(`details`)),
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  PRIMARY KEY (`id`),
  KEY `idx_timeline_incident` (`incident_id`,`created_at`,`id`),
  KEY `idx_timeline_decision` (`decision_id`,`incident_id`),
  CONSTRAINT `fk_timeline_decision` FOREIGN KEY (`decision_id`, `incident_id`) REFERENCES `incident_decisions` (`id`, `incident_id`),
  CONSTRAINT `fk_timeline_incident` FOREIGN KEY (`incident_id`) REFERENCES `incidents` (`id`),
  CONSTRAINT `chk_timeline_actor` CHECK (char_length(trim(`actor`)) >= 1),
  CONSTRAINT `chk_timeline_event` CHECK (char_length(trim(`event_type`)) >= 1)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8mb4 */;
CREATE TABLE `response_executions` (
  `decision_id` bigint(20) unsigned NOT NULL,
  `incident_id` bigint(20) unsigned NOT NULL,
  `execution_id` char(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `phase` enum('claimed','active','recovered','failed','uncertain') NOT NULL,
  `created_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `updated_at` datetime(3) NOT NULL DEFAULT current_timestamp(3),
  `result` longtext NOT NULL CHECK (json_valid(`result`)),
  PRIMARY KEY (`decision_id`),
  UNIQUE KEY `execution_id` (`execution_id`),
  KEY `fk_response_decision` (`decision_id`,`incident_id`),
  KEY `idx_response_phase` (`phase`,`created_at`),
  CONSTRAINT `fk_response_decision` FOREIGN KEY (`decision_id`, `incident_id`) REFERENCES `incident_decisions` (`id`, `incident_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*M!100616 SET NOTE_VERBOSITY=@OLD_NOTE_VERBOSITY */;

