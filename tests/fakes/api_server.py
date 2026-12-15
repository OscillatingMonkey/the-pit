#!/usr/bin/env python3
"""Stand-in for the cloud APIs in tests (stdlib only). Listens on 127.0.0.1, writes its port to
argv[1], and appends every request (method, path, headers, body) to argv[2] as JSON lines.
AWS requests are checked against a recomputed Signature Version 4."""
import hashlib, hmac, json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "fake-api-token"
AWS_KEY, AWS_SECRET = "AKIAFAKEFAKEFAKE0001", "fake/aws+secret"
store = {"sm": {}, "ssm": {}, "cf": {}, "netlify": {}, "supabase": {}}

def sigv4_ok(h, method, path, body):
    auth = h.get("authorization", "")
    try:
        cred = auth.split("Credential=")[1].split(",")[0]
        signed = auth.split("SignedHeaders=")[1].split(",")[0]
        sig = auth.split("Signature=")[1]
    except IndexError:
        return False
    key_id, date, region, service, _ = cred.split("/")
    if key_id != AWS_KEY: return False
    canon_h = "".join(f"{n}:{' '.join(h.get(n, '').split())}\n" for n in signed.split(";"))
    canon = f"{method}\n{path}\n\n{canon_h}\n{signed}\n{hashlib.sha256(body).hexdigest()}"
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = f"AWS4-HMAC-SHA256\n{h.get('x-amz-date')}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"
    k = ("AWS4" + AWS_SECRET).encode()
    for part in (date, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    return hmac.compare_digest(hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest(), sig)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        h = {k.lower(): v for k, v in self.headers.items()}
        with open(sys.argv[2], "a") as f:
            f.write(json.dumps({"method": self.command, "path": self.path, "headers": h, "body": body.decode("utf-8", "replace")}) + "\n")
        u = urllib.parse.urlparse(self.path); p = u.path; q = urllib.parse.parse_qs(u.query)
        if "x-amz-target" in h or b"GetCallerIdentity" in body:
            if not sigv4_ok(h, self.command, p, body):
                return self.reply(403, {"__type": "SignatureDoesNotMatch", "message": "bad signature"})
            if b"GetCallerIdentity" in body:
                return self.reply(200, {"GetCallerIdentityResponse": {"GetCallerIdentityResult": {"Arn": "arn:aws:iam::123456789012:user/pit"}}})
            t = h["x-amz-target"]; d = json.loads(body)
            if t == "secretsmanager.PutSecretValue":
                if d["SecretId"] not in store["sm"]:
                    return self.reply(400, {"__type": "ResourceNotFoundException", "message": "not found"})
                store["sm"][d["SecretId"]] = d["SecretString"]; return self.reply(200, {})
            if t == "secretsmanager.CreateSecret":
                store["sm"][d["Name"]] = d["SecretString"]; return self.reply(200, {})
            if t == "secretsmanager.ListSecrets":
                pre = d["Filters"][0]["Values"][0]
                return self.reply(200, {"SecretList": [{"Name": k} for k in store["sm"] if k.startswith(pre)]})
            if t == "AmazonSSM.PutParameter":
                store["ssm"][d["Name"]] = d["Value"]; return self.reply(200, {"Version": 1})
            if t == "AmazonSSM.DescribeParameters":
                path = d["ParameterFilters"][0]["Values"][0].rstrip("/") + "/"
                return self.reply(200, {"Parameters": [{"Name": k} for k in store["ssm"] if k.startswith(path) and "/" not in k[len(path):]]})
            return self.reply(400, {"__type": "UnknownOperationException"})
        if h.get("authorization") != "Bearer " + TOKEN:
            return self.reply(401, {"message": "bad token", "errors": [{"message": "bad token"}]})
        parts = p.strip("/").split("/")
        if p == "/client/v4/user/tokens/verify":
            return self.reply(200, {"success": True, "result": {"status": "active"}})
        if p.startswith("/client/v4/accounts/") and p.endswith("/secrets"):
            if self.command == "PUT":
                d = json.loads(body); store["cf"][d["name"]] = d["text"]
                return self.reply(200, {"success": True, "result": {"name": d["name"], "type": d["type"]}})
            return self.reply(200, {"success": True, "result": [{"name": k, "type": "secret_text"} for k in store["cf"]]})
        if p == "/api/v1/user":
            return self.reply(200, {"email": "me@example.test"})
        if p.startswith("/api/v1/sites/"):
            return self.reply(200, {"id": parts[-1], "account_id": "acct1"})
        if p.startswith("/api/v1/accounts/acct1/env"):
            if q.get("site_id") != ["site1"]: return self.reply(400, {"message": "site_id"})
            if self.command == "PATCH":
                if parts[-1] not in store["netlify"]: return self.reply(404, {"message": "not found"})
                store["netlify"][parts[-1]] = json.loads(body); return self.reply(201, {})
            if self.command == "POST":
                for v in json.loads(body): store["netlify"][v["key"]] = v["values"][0]
                return self.reply(201, [])
        if p == "/graphql/v2":
            d = json.loads(body)
            if "me" in d["query"]: return self.reply(200, {"data": {"me": {"email": "me@example.test"}}})
            return self.reply(200, {"data": {"variableCollectionUpsert": True}})
        if p == "/v1/owners":
            return self.reply(200, [{"owner": {"name": "My Team"}, "cursor": "x"}])
        if p.startswith("/v1/services/") and self.command == "PUT":
            return self.reply(200, {"key": parts[-1], "value": json.loads(body)["value"]})
        if p == "/v1/projects":
            return self.reply(200, [{"id": "ref1"}])
        if p == "/v1/projects/ref1/secrets":
            if self.command == "POST":
                for v in json.loads(body): store["supabase"][v["name"]] = v["value"]
                return self.reply(201, {})
            return self.reply(200, [{"name": k, "value": hashlib.sha256(v.encode()).hexdigest()} for k, v in store["supabase"].items()])
        return self.reply(404, {"message": "no such route " + p})

    do_GET = do_PUT = do_POST = do_PATCH = handle_any

srv = HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(srv.server_address[1]))
srv.serve_forever()
