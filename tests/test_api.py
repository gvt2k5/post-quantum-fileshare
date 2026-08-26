from fastapi.testclient import TestClient
from app.main import app
def test_auth_upload_download(tmp_path):
 import app.main as main
 main.DATA=tmp_path
 c=TestClient(app); c.post('/auth/register',json={'username':'alice','password':'password123'}); t=c.post('/auth/login',json={'username':'alice','password':'password123'}).json()['access_token']; h={'Authorization':'Bearer '+t}; r=c.post('/files/upload?mode=hybrid',headers=h,files={'file':('x.bin',b'abc','application/octet-stream')}); assert c.get('/files/'+r.json()['id']+'/download',headers=h).content==b'abc'
