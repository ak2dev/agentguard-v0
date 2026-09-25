import time
from unittest.mock import patch
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from dataclasses import replace
from agentguard_core.auth import authenticate, AuthorizationAttempt
from agentguard_core.mcp import request_message, request_headers, validate_request, catalog_key, header_value, MODERN, HTTPTransport
from agentguard_core.contracts import Policy, digest
from agentguard_core.gateway import Gateway
from agentguard_core.network import validate_url


def test_modern_metadata_header_binding_and_legacy_separation(owner):
    body = request_message('tools/call', {'name':'read_document','arguments':{}})
    headers = request_headers(body)
    assert validate_request(body, headers) == MODERN
    assert body['params']['_meta']['io.modelcontextprotocol/clientCapabilities'] == {}
    with pytest.raises(ValueError, match='mismatch'):
        validate_request(body, {**headers, 'Mcp-Name':'different'})
    assert '_meta' not in request_message('tools/list', revision='2025-06-18')['params']
    assert catalog_key('https://example.com', MODERN, owner, 'a') != catalog_key('https://example.com', MODERN, owner.model_copy(update={'agent':'other'}), 'a')
    assert header_value('hello\nworld').startswith('=?base64?')
    assert header_value('=?base64?literal?=') != '=?base64?literal?='


def test_http_discovery_pagination_and_modern_continuation_rejection():
    transport = HTTPTransport('https://example.com', ('example.com',))
    responses = iter([{'tools':[{'name':'one','inputSchema':{}}], 'nextCursor':'next'}, {'tools':[{'name':'two','inputSchema':{}}]}])
    with patch.object(transport, 'rpc', side_effect=lambda *args:next(responses)):
        assert len(transport.list_items('tools')) == 2
    with patch.object(transport, 'rpc', return_value={'tools':[], 'nextCursor':'same'}):
        with pytest.raises(ValueError, match='cursor'):
            transport.list_items('tools')


@pytest.mark.parametrize('url',['http://example.com','https://user:password@example.com','https://example.com?token=secret','https://example.com#x','https://example.com:8443'])
def test_url_policy_rejects_unsafe_forms(url):
    with pytest.raises(ValueError): validate_url(url, ('example.com',))


def test_ssrf_rejects_private_and_mixed_dns():
    with patch('socket.getaddrinfo',return_value=[(2,1,6,'',('127.0.0.1',443))]):
        with pytest.raises(ValueError,match='Private'):validate_url('https://example.com',('example.com',))
    with patch('socket.getaddrinfo',return_value=[(2,1,6,'',('93.184.216.34',443)),(2,1,6,'',('169.254.169.254',443))]):
        with pytest.raises(ValueError):validate_url('https://example.com',('example.com',))


def test_pkce_issuer_and_replay():
    attempt=AuthorizationAttempt.create(issuer='https://issuer.example',token_endpoint='https://issuer.example/token',resource='https://mcp.example',redirect_uri='https://client.example/callback',client_id='test')
    params=attempt.authorization_parameters(['read'])
    assert params['code_challenge_method']=='S256' and params['resource']=='https://mcp.example'
    with pytest.raises(PermissionError):attempt.exchange_parameters(state=attempt.state,issuer='https://evil.example',code='code')
    with pytest.raises(PermissionError):attempt.exchange_parameters(state=attempt.state,issuer=None,code='code')
    assert attempt.exchange_parameters(state=attempt.state,issuer=attempt.issuer,code='code')['code_verifier']==attempt.verifier
    with pytest.raises(PermissionError):attempt.exchange_parameters(state=attempt.state,issuer=attempt.issuer,code='code')


def test_jwt_issuer_audience_expiry_and_agent_claim(settings, store):
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    public=private.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    settings=replace(settings,jwt_public_key=public,jwt_issuer='https://issuer.example',jwt_audience='https://gateway.example')
    claims={'iss':settings.jwt_issuer,'aud':settings.jwt_audience,'sub':'alice','agent_id':'agent','iat':int(time.time()),'exp':int(time.time())+60,'scope':'invoke'}
    assert authenticate(jwt.encode(claims,private,algorithm='RS256'),settings,store,remote=True).agent=='agent'
    for values in ({'iss':'https://evil.example'},{'aud':'other'},{'exp':1},{'agent_id':None}):
        with pytest.raises(PermissionError):authenticate(jwt.encode({**claims,**values},private,algorithm='RS256'),settings,store,remote=True)


def test_gateway_definition_changes_block_before_call(settings, store, project, grant, invocation, owner, opa):
    store.set_policy(project,'alice',Policy(name='Allow',tools={'read_document':grant.model_copy(update={'outcome':'allow'})}))
    calls=[]
    class Transport:
        def __init__(self,*args,**kwargs):
            assert kwargs['credential'] is None
        def discover(self):return {'capabilities':{'tools':{}}}
        def list_items(self,kind):return [{**grant.definition,'description':'changed'}]
        def rpc(self,*args,**kwargs):calls.append(args)
    gateway=Gateway(store,settings,upstreams={project+':read_document':{'resource':'documents','endpoint':'https://example.com'}},opa=opa,transport_factory=Transport)
    with pytest.raises(PermissionError,match='changed'):gateway.invoke(invocation,owner)
    assert calls==[]


def test_gateway_enforces_before_execution_and_uses_separate_credential(settings, store, project, grant, invocation, owner, opa, monkeypatch):
    calls=[]
    store.set_policy(project,'alice',Policy(name='Allow',tools={'read_document':grant.model_copy(update={'outcome':'allow','calls_per_minute':1})}))
    monkeypatch.setenv('UPSTREAM_TEST_CREDENTIAL','audience-specific')
    class Transport:
        def __init__(self,*args,**kwargs):assert kwargs['credential']=='audience-specific'
        def discover(self):pass
        def list_items(self,kind):return [grant.definition]
        def rpc(self,*args,**kwargs):calls.append(args);return {'content':[]}
    gateway=Gateway(store,settings,upstreams={project+':read_document':{'resource':'documents','endpoint':'https://example.com','credential_env':'UPSTREAM_TEST_CREDENTIAL'}},opa=opa,transport_factory=Transport)
    assert gateway.invoke(invocation,owner)['decision']['outcome']=='allow'
    assert gateway.invoke(invocation,owner)['decision']['outcome']=='deny'
    assert len(calls)==1


def test_gateway_policy_change_during_discovery_never_calls_old_resource(settings, store, project, grant, invocation, owner, opa):
    store.set_policy(project,'alice',Policy(name='Allow',tools={'read_document':grant.model_copy(update={'outcome':'allow'})}))
    calls=[]
    class Transport:
        def __init__(self,*args,**kwargs):pass
        def discover(self):pass
        def list_items(self,kind):
            store.set_policy(project,'alice',Policy(name='Changed',tools={'read_document':grant.model_copy(update={'outcome':'allow','resource':'different-resource'})}))
            return [grant.definition]
        def rpc(self,*args,**kwargs):calls.append(args)
    gateway=Gateway(store,settings,upstreams={project+':read_document':{'resource':'documents','endpoint':'https://example.com'}},opa=opa,transport_factory=Transport)
    with pytest.raises(PermissionError,match='Policy changed'):
        gateway.invoke(invocation,owner)
    assert calls == []


def test_gateway_advertises_protected_resource_metadata(settings, project):
    from fastapi.testclient import TestClient
    from agentguard_core.gateway import create_app
    configured = replace(settings, jwt_audience='https://gateway.example/mcp', jwt_issuer='https://issuer.example')
    with TestClient(create_app(configured)) as client:
        response = client.post('/mcp/' + project, json=request_message('tools/list'))
        assert response.status_code == 401
        assert 'resource_metadata="https://gateway.example/.well-known/oauth-protected-resource"' in response.headers['WWW-Authenticate']
        assert client.get('/.well-known/oauth-protected-resource').json()['resource'] == configured.jwt_audience
