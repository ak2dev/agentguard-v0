import asyncio
import base64
import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException
from pydantic import ValidationError

from agentguard_core.api import create_app, FileInput, ScanInput, RequestBudget
from agentguard_core.ingestion import ArtifactStore
from agentguard_core import ingestion
from agentguard_core.upload_limits import MAX_FILE, MAX_FILES, MAX_UPLOAD, MAX_REQUEST, MAX_ARCHIVE, public_limits


def test_limits_endpoint_and_models_agree(settings, store):
    with TestClient(create_app(settings)) as client:
        assert client.get('/api/upload-limits').status_code == 401
        response = client.get('/api/upload-limits', headers={'Authorization': 'Bearer ' + store.issue_token('alice')})
        assert response.json() == public_limits()
    assert MAX_FILE == 32 * 1024**2 and MAX_UPLOAD == 256 * 1024**2
    assert MAX_REQUEST > (MAX_UPLOAD + 2) // 3 * 4 + MAX_FILES * 512 * 6
    assert ScanInput.model_fields['files'].metadata[0].max_length == MAX_FILES
    files = [FileInput(path=f'{i}.txt', content_base64='') for i in range(MAX_FILES)]
    assert len(ScanInput(kind='skill', files=files).files) == MAX_FILES
    with pytest.raises(ValidationError):
        ScanInput(kind='skill', files=files + [files[0]])


@pytest.mark.parametrize('kind,name', [('skill', 'SKILL.md'), ('mcp_config', 'mcp.json')])
def test_real_api_accepts_files_above_old_limits(settings, store, project, kind, name):
    # 33 MiB decoded / 44 MiB JSON: exceeds the old file, UI and HTTP budgets.
    content = base64.b64encode(b' ' * (11 * 1024**2)).decode()
    with TestClient(create_app(settings)) as client:
        headers = {'Authorization': 'Bearer ' + store.issue_token('alice')}
        response = client.post(f'/api/projects/{project}/scans', headers=headers, json={
            'kind': kind, 'files': [{'path': f'{i}/{name}', 'content_base64': content} for i in range(3)],
            'options': {'analyzers': ['agentguard']},
        })
    assert response.status_code == 202, response.text
    location = ArtifactStore(settings.storage).location(response.json()['artifact_sha256'])
    assert (location / '0' / name).stat().st_size == 11 * 1024**2


def test_ingestion_exact_file_limit_and_aggregate_cleanup(tmp_path, monkeypatch):
    storage = ArtifactStore(tmp_path)
    content = b'x' * MAX_FILE
    artifact = storage.ingest([('asset.bin', content, False)])
    assert artifact.files[0]['size'] == MAX_FILE
    with pytest.raises(ValueError, match='size'):
        storage.ingest([('asset.bin', content + b'x', False)])
    with pytest.raises(ValueError, match='size'):
        storage.ingest([('a', b'123', False), ('b', b'456', False)], max_total=5)
    monkeypatch.setattr(ingestion, 'MAX_ENTRIES', 3)
    with pytest.raises(ValueError, match='directory count'):
        storage.ingest([('a/b/c/d', b'x', False)])
    assert not list(storage.root.glob('ingest-*'))


def test_zip_above_former_archive_limit(settings, store, project):
    # Stored ZIP avoids a fake highly compressible archive that bomb protection rejects.
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_STORED) as archive:
        for i in range(3):
            archive.writestr(f'{i}.bin', b'0' * (11 * 1024**2))
    with TestClient(create_app(settings)) as client:
        response = client.post(f'/api/projects/{project}/scans/archive',
                               headers={'Authorization': 'Bearer ' + store.issue_token('alice'), 'Content-Type': 'application/zip'},
                               content=stream.getvalue())
    assert response.status_code == 202, response.text


def test_request_budget_streaming_header_limits_and_slot_release():
    async def check():
        observed, output = [], []
        async def app(scope, receive, send):
            while True:
                part = await receive()
                observed.append(part['body'])
                if not part.get('more_body'):
                    break
        budget = RequestBudget(app, maximum=6)
        scope = {'type': 'http', 'method': 'POST', 'path': '/api/projects/p/scans', 'headers': []}
        async def send(message):
            output.append(message)
        def receiver(parts):
            items = iter(parts)
            async def receive():
                return next(items)
            return receive
        chunks = [{'type': 'http.request', 'body': b'abc', 'more_body': True}, {'type': 'http.request', 'body': b'def'}]
        await budget(scope, receiver(chunks), send)
        assert observed == [b'abc', b'def'] and budget.active_uploads == 0
        chunks[-1]['body'] = b'defg'
        await budget(scope, receiver(chunks), send)
        assert output[0]['status'] == 413 and budget.active_uploads == 0
        for path, limit in [('/api/projects/p/scans', MAX_REQUEST), ('/api/projects/p/scans/archive', MAX_ARCHIVE), ('/api/projects', 32 * 1024**2)]:
            output.clear()
            await RequestBudget(app)({**scope, 'path': path, 'headers': [(b'content-length', str(limit + 1).encode())]}, receiver([]), send)
            assert output[0]['status'] == 413  # Rejected before receive is called.
        output.clear()
        budget.active_uploads = 1
        await budget(scope, receiver([]), send)
        assert output[0]['status'] == 429
        assert budget.active_uploads == 1
        output.clear()
        def reject_upload(scope):
            raise HTTPException(401, 'Authentication required')
        guarded = RequestBudget(app, authorize_upload=reject_upload)
        await guarded(scope, receiver([]), send)
        assert output[0]['status'] == 401 and guarded.active_uploads == 0
    asyncio.run(check())
