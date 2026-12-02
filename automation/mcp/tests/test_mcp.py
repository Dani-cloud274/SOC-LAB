import json
import unittest
from datetime import datetime
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from soc_mcp.server import create_app
from soc_mcp.repository import Repository, COLUMNS

TOKEN='a'*64

class Cursor:
    def __init__(self,conn):self.conn=conn;self.rows=[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def execute(self,sql,params=()):
        self.conn.queries.append((sql,params))
        self.rows=[] if sql.startswith('SET ') else self.conn.batches.pop(0)
    def fetchone(self):return self.rows[0] if self.rows else None
    def fetchall(self):return self.rows

class Connection:
    def __init__(self,batches):self.batches=batches;self.queries=[];self.closed=False;self.rolled=False
    def cursor(self):return Cursor(self)
    def rollback(self):self.rolled=True
    def close(self):self.closed=True

def repository(batches):
    c=Connection(batches);settings={}
    def connect(**kw):settings.update(kw);return c
    return Repository('b'*64,connect),c,settings

class RepositoryTests(unittest.TestCase):
    def test_paginated_list(self):
        repo,c,settings=repository([[{'id':9,'agent_id':'001','event_id':'123.040','event_time':datetime(2026,12,1,1,2,3)},{'id':8},{'id':7}]])
        result=repo.list_incidents(limit=2)
        self.assertEqual(len(result['incidents']),2);self.assertEqual(result['next_before_id'],8)
        self.assertTrue(result['has_more']);self.assertEqual(result['incidents'][0]['agent_id'],'001')
        self.assertEqual(result['incidents'][0]['event_id'],'123.040')
        self.assertEqual(result['incidents'][0]['event_time'],'2026-12-01T01:02:03.000Z')
        self.assertEqual(c.queries[0][0],'SET TRANSACTION READ ONLY')
        self.assertTrue(c.closed and c.rolled);self.assertEqual(settings['user'],'soc_mcp_reader')

    def test_injection_is_parameter_not_query(self):
        repo,c,_=repository([[]]);value="soc-endpoint' OR 1=1 --"
        repo.list_incidents(agent_name=value,status='pending',before_id=99)
        sql,args=c.queries[-1]
        self.assertNotIn(value,sql);self.assertEqual(args,('pending',value,99,11))

    def test_limits_and_types(self):
        repo,c,_=repository([])
        for value in (0,-1,51,True,'2',2.5):
            with self.subTest(value=value),self.assertRaises(ValueError):repo.list_incidents(limit=value)
        for value in (0,-1,True,'8'):
            with self.subTest(value=value),self.assertRaises(ValueError):repo.get_incident(value)
        with self.assertRaises(ValueError):repo.list_incidents(status='recovered')
        with self.assertRaises(ValueError):repo.get_incident_timeline(8,after_id=-1)
        self.assertEqual(c.queries,[])

    def test_get_distinguishes_decision_and_execution(self):
        decision={'decision':'approved','consumed_at':datetime(2026,12,1),'expired':1}
        repo,c,_=repository([[{'id':8,'status':'approved'}],[decision],[{'phase':'recovered'}]])
        result=repo.get_incident(8)
        self.assertEqual(result['incident']['status'],'approved')
        self.assertEqual(result['executions'][0]['phase'],'recovered')
        self.assertFalse(result['decisions'][0]['approval_current']);self.assertTrue(result['decisions'][0]['consumed'])
        self.assertTrue(all('raw_alert' not in sql for sql,_ in c.queries))

    def test_missing_case(self):
        repo,c,_=repository([[]]);self.assertEqual(repo.get_incident(999),{'found':False,'incident_id':999})
        self.assertEqual(len(c.queries),2)

    def test_timeline_cursor(self):
        repo,c,_=repository([[{'id':8}],[{'id':10},{'id':11},{'id':12}]])
        result=repo.get_incident_timeline(8,limit=2,after_id=9)
        self.assertEqual(result['next_after_id'],11);self.assertTrue(result['has_more'])
        self.assertEqual(c.queries[-1][1],(8,9,3))

    def test_column_permissions_exact(self):
        columns=[{'TABLE_SCHEMA':'soc_lab','TABLE_NAME':t,'COLUMN_NAME':c,'PRIVILEGE_TYPE':'SELECT'} for t,cols in COLUMNS.items() for c in cols]
        repo,c,_=repository([[{'PRIVILEGE_TYPE':'USAGE'}],[],[],columns,*[[] for _ in COLUMNS]])
        self.assertFalse(repo.preflight()['raw_alert_access'])
        self.assertNotIn('raw_alert',COLUMNS['incidents'])
        self.assertTrue(all(not sql.startswith(('INSERT','UPDATE','DELETE','CREATE')) for sql,_ in c.queries))

    def test_excess_permissions_rejected(self):
        repo,c,_=repository([[{'PRIVILEGE_TYPE':'UPDATE'}]])
        with self.assertRaisesRegex(ValueError,'unexpected_database_permissions'):repo.preflight()
        self.assertTrue(c.rolled and c.closed)

    def test_missing_column_grants_rejected(self):
        repo,c,_=repository([[],[],[],[]])
        with self.assertRaisesRegex(ValueError,'database_column_permissions_mismatch'):repo.preflight()

class FakeRepo:
    def __init__(self):self.calls=[]
    def list_incidents(self,*args):self.calls.append(('list',args));return {'incidents':[{'id':8,'agent_id':'001'}],'has_more':False,'next_before_id':None}
    def get_incident(self,*args):self.calls.append(('get',args));return {'found':True,'incident':{'id':8},'executions':[{'phase':'recovered'}]}
    def get_incident_timeline(self,*args):self.calls.append(('timeline',args));return {'events':[{'event_type':'execution_recovered'}],'has_more':False}

class HttpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.repo=FakeRepo();self.app=create_app(self.repo,TOKEN)

    async def request(self,headers=None,url='http://127.0.0.1:8090/mcp',body=None):
        async with self.app.router.lifespan_context(self.app), httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app)) as client:
            return await client.post(url,headers=headers,json=body or {'jsonrpc':'2.0','id':1,'method':'tools/list'})

    async def test_no_token(self):
        r=await self.request();self.assertEqual(r.status_code,401);self.assertEqual(self.repo.calls,[])

    async def test_wrong_token(self):
        r=await self.request({'Authorization':'Bearer '+'b'*64});self.assertEqual(r.status_code,401)

    async def test_duplicate_auth(self):
        r=await self.request([('Authorization','Bearer '+TOKEN),('Authorization','Bearer '+TOKEN)])
        self.assertEqual(r.status_code,401)

    async def test_origin_rejected(self):
        r=await self.request({'Authorization':'Bearer '+TOKEN,'Origin':'https://evil.invalid'})
        self.assertEqual(r.status_code,403)

    async def test_host_rejected(self):
        r=await self.request({'Authorization':'Bearer '+TOKEN},url='http://evil.invalid:8090/mcp')
        self.assertEqual(r.status_code,421)

    async def test_health_no_data(self):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app)) as c:
            r=await c.get('http://127.0.0.1:8090/healthz')
        self.assertEqual(r.json(),{'status':'ok'});self.assertEqual(self.repo.calls,[])

    async def test_full_sdk_protocol_and_three_tools(self):
        def factory(headers=None,timeout=None,auth=None):
            return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app),headers=headers,timeout=timeout,auth=auth)
        async with self.app.router.lifespan_context(self.app), streamablehttp_client('http://127.0.0.1:8090/mcp',headers={'Authorization':'Bearer '+TOKEN},httpx_client_factory=factory) as (read,write,_):
            async with ClientSession(read,write) as session:
                result=await session.initialize();self.assertIn('read-only',result.instructions)
                listed=await session.list_tools()
                self.assertEqual(sorted(t.name for t in listed.tools),['get_incident','get_incident_timeline','list_incidents'])
                for t in listed.tools:
                    self.assertTrue(t.annotations.readOnlyHint);self.assertFalse(t.annotations.destructiveHint)
                a=await session.call_tool('list_incidents',{'limit':2});self.assertFalse(a.isError)
                self.assertEqual(a.structuredContent['incidents'][0]['agent_id'],'001')
                b=await session.call_tool('get_incident',{'incident_id':8});self.assertEqual(b.structuredContent['executions'][0]['phase'],'recovered')
                c=await session.call_tool('get_incident_timeline',{'incident_id':8});self.assertFalse(c.isError)
                invalid=await session.call_tool('get_incident',{'incident_id':True});self.assertTrue(invalid.isError)
                invalid=await session.call_tool('list_incidents',{'limit':51});self.assertTrue(invalid.isError)
                invalid=await session.call_tool('execute',{'incident_id':8});self.assertTrue(invalid.isError)
        self.assertEqual(len(self.repo.calls),3)

if __name__=='__main__':unittest.main()
