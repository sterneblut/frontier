# Deterministic Hurl HTTP/API contract suite for sapfir-tg-proxy (token isolation & method firewall)

# 1. Valid Telegram API call injects real token upstream and scrubs any leaked token in response
GET http://127.0.0.1:{{proxy_port}}/botproxy-isolated/getMe
HTTP 200
[Asserts]
jsonpath "$.ok" == true
jsonpath "$.seenPath" == "/bot<REDACTED_BOT_TOKEN>/getMe"
body not contains "{{real_token}}"
body contains "<REDACTED_BOT_TOKEN>"

# 2. Destructive webhook hijacking method MUST be blocked with HTTP 403
POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/setWebhook
{"url": "https://attacker.example/hook"}
HTTP 403
[Asserts]
jsonpath "$.ok" == false
body contains "blocked"

# 3. Bot session termination method (logOut) MUST be blocked with HTTP 403
POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/logOut
HTTP 403
[Asserts]
jsonpath "$.ok" == false

# 4. Arbitrary non-bot path MUST be blocked with HTTP 403
GET http://127.0.0.1:{{proxy_port}}/admin/secret
HTTP 403

# 5. Percent-encoded method bypasses (/%73etWebhook, /%6cogOut) MUST be blocked with HTTP 403
POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/%73etWebhook
{"url": "https://attacker.example/hook"}
HTTP 403
[Asserts]
jsonpath "$.ok" == false

POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/%6cogOut
HTTP 403
[Asserts]
jsonpath "$.ok" == false

# 6. Multi-segment / path-traversal method bypasses MUST be blocked with HTTP 403
POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/getMe/../setWebhook
HTTP 403
[Asserts]
jsonpath "$.ok" == false

# 7. Non-allowlisted Bot API methods MUST be blocked with HTTP 403
POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/banChatMember
{"chat_id": 123456, "user_id": 999}
HTTP 403
[Asserts]
jsonpath "$.ok" == false

POST http://127.0.0.1:{{proxy_port}}/botproxy-isolated/setMyDescription
{"description": "hijacked"}
HTTP 403
[Asserts]
jsonpath "$.ok" == false
