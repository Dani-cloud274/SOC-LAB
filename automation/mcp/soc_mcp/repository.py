import json
from contextlib import contextmanager
from datetime import datetime
import pymysql
from pymysql.cursors import DictCursor

USER = 'soc_mcp_reader'
from .repository_config import COLUMNS
STATES = ('all','pending','approved','rejected')

def integer(value, minimum=1, maximum=9223372036854775807):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('invalid_integer')
    return value

def clean(value, limit=2000):
    if isinstance(value, datetime): return value.isoformat(timespec='milliseconds')+'Z'
    if isinstance(value, str):
        return value[:limit] + (' [truncated]' if len(value)>limit else '')
    if isinstance(value, dict): return {k:clean(v,limit) for k,v in value.items()}
    if isinstance(value, list): return [clean(v,limit) for v in value]
    return value


class Repository:
    def __init__(self, password, connector=pymysql.connect):
        self.password, self.connector = password, connector

    @contextmanager
    def connection(self):
        conn = self.connector(host='mariadb',user=USER,password=self.password,
            database='soc_lab',charset='utf8mb4',cursorclass=DictCursor,
            connect_timeout=3,read_timeout=5,write_timeout=5,autocommit=False,
            init_command="SET time_zone='+00:00', max_statement_time=3")
        try:
            with conn.cursor() as cur: cur.execute('SET TRANSACTION READ ONLY')
            yield conn
        finally:
            try: conn.rollback()
            finally: conn.close()

    def preflight(self):
        with self.connection() as conn, conn.cursor() as cur:
            # Column grants only; raw_alert is deliberately not readable.
            grantee="'"+USER+"'@'%'"
            for kind in ('USER','SCHEMA','TABLE'):
                cur.execute('SELECT PRIVILEGE_TYPE FROM information_schema.'+kind+'_PRIVILEGES WHERE GRANTEE=%s', (grantee,))
                privileges={r['PRIVILEGE_TYPE'] for r in cur.fetchall()}
                if privileges - {'USAGE'}: raise ValueError('unexpected_database_permissions')
            cur.execute('SELECT TABLE_SCHEMA,TABLE_NAME,COLUMN_NAME,PRIVILEGE_TYPE FROM information_schema.COLUMN_PRIVILEGES WHERE GRANTEE=%s',(grantee,))
            actual={(r['TABLE_SCHEMA'],r['TABLE_NAME'],r['COLUMN_NAME'],r['PRIVILEGE_TYPE']) for r in cur.fetchall()}
            expected={('soc_lab',table,column,'SELECT') for table,cols in COLUMNS.items() for column in cols}
            if actual != expected: raise ValueError('database_column_permissions_mismatch')
            for table,cols in COLUMNS.items():
                cur.execute('SELECT '+','.join(cols)+' FROM '+table+' LIMIT 0');cur.fetchall()
        return {'database':'ready','permissions':'column_select_only','raw_alert_access':False}

    def list_incidents(self, status='all', agent_name=None, limit=10, before_id=None):
        if status not in STATES: raise ValueError('invalid_status')
        integer(limit,1,50)
        if before_id is not None:integer(before_id)
        if agent_name is not None and (not isinstance(agent_name,str) or not 1<=len(agent_name)<=128 or '\x00' in agent_name):
            raise ValueError('invalid_agent_name')
        where=[]; params=[]
        if status!='all':where.append('i.status=%s');params.append(status)
        if agent_name is not None:where.append('i.agent_name=%s');params.append(agent_name)
        if before_id is not None:where.append('i.id < %s');params.append(before_id)
        query='SELECT i.id,i.event_id,i.event_time,i.agent_id,i.agent_name,i.rule_id,i.rule_level,LEFT(i.description,2000) AS description,i.status,i.delivery_count FROM incidents i'
        if where:query+=' WHERE '+' AND '.join(where)
        query+=' ORDER BY i.id DESC LIMIT %s';params.append(limit+1)
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute(query,tuple(params));rows=cur.fetchall()
        more=len(rows)>limit;rows=rows[:limit]
        return clean({'incidents':rows,'has_more':more,'next_before_id':rows[-1]['id'] if more else None,'timestamps':'UTC','source':'soc_lab.incidents'})

    def get_incident(self, incident_id):
        integer(incident_id)
        # Bound free text before fetching it; raw_alert is excluded by grants.
        fields=','.join('LEFT('+c+',2000) AS '+c if c in ('description','file_path') else c for c in COLUMNS['incidents'])
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute('SELECT '+fields+' FROM incidents WHERE id=%s',(incident_id,));incident=cur.fetchone()
            if incident is None:return {'found':False,'incident_id':incident_id}
            cur.execute('SELECT '+','.join(COLUMNS['incident_decisions'])+', UTC_TIMESTAMP(3) >= expires_at AS expired FROM incident_decisions WHERE incident_id=%s ORDER BY id LIMIT 10',(incident_id,));decisions=cur.fetchall()
            cur.execute('SELECT '+','.join(COLUMNS['response_executions'])+' FROM response_executions WHERE incident_id=%s ORDER BY decision_id LIMIT 10',(incident_id,));executions=cur.fetchall()
        for d in decisions:
            d['approval_current']=d['decision']=='approved' and d['consumed_at'] is None and d['expired']==0
            d['consumed']=d['consumed_at'] is not None
        return clean({'found':True,'incident':incident,'decisions':decisions,'executions':executions,'timestamps':'UTC','notice':'Incident status, approval validity and execution phase are different fields.'})

    def get_incident_timeline(self, incident_id, limit=20, after_id=0):
        integer(incident_id);integer(limit,1,50);integer(after_id,0)
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute('SELECT id FROM incidents WHERE id=%s',(incident_id,))
            if cur.fetchone() is None:return {'found':False,'incident_id':incident_id}
            cur.execute("SELECT id,incident_id,decision_id,event_type,actor,created_at,LEFT(JSON_UNQUOTE(JSON_EXTRACT(details,'$.reason')),1000) AS reason FROM incident_timeline WHERE incident_id=%s AND id>%s ORDER BY id LIMIT %s",(incident_id,after_id,limit+1));rows=cur.fetchall()
        more=len(rows)>limit;rows=rows[:limit]
        return clean({'found':True,'incident_id':incident_id,'events':rows,'has_more':more,'next_after_id':rows[-1]['id'] if more else None,'timestamps':'UTC','notice':'The initial receipt may be shown by the panel from incidents.received_at; it need not be a timeline row.'})
