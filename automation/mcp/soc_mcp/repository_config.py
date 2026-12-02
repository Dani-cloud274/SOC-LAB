COLUMNS = {
    'incidents': ('id','manager_name','event_id','event_time','agent_id','agent_name','agent_ip','rule_id','rule_level','description','file_path','event_type','status','received_at','last_received_at','delivery_count'),
    'incident_decisions': ('id','incident_id','decision','action_code','target_agent_id','target_ip','duration_seconds','analyst','reason','created_at','expires_at','consumed_at'),
    'incident_timeline': ('id','incident_id','decision_id','event_type','actor','details','created_at'),
    'response_executions': ('decision_id','incident_id','execution_id','phase','created_at','updated_at'),
}
