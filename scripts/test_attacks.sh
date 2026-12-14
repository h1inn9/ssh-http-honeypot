#!/bin/bash
# Quick attack smoke script for testing the Honeypot Network system
# NOTE: For full assertion-based testing (functional + hardening), run:
#       go run ./scripts/pentest
# Run: bash scripts/test_attacks.sh

BACKEND="http://localhost:9090"
SSH_HOST="localhost"
SSH_PORT="2222"
HTTP_HOST="http://localhost:4488"

echo "=== TEST 1: SSH Brute Force ==="
for user in root admin test ubuntu; do
    for pass in password 123456 admin root toor; do
        sshpass -p "$pass" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -p $SSH_PORT $user@$SSH_HOST exit 2>/dev/null
        echo "  Tried $user:$pass"
    done
done

echo ""
echo "=== TEST 2: HTTP Brute Force Login ==="
for user in admin root administrator; do
    for pass in admin password 123456; do
        curl -s -o /dev/null -X POST "$HTTP_HOST/wp-login.php" \
            -d "username=$user&password=$pass"
        echo "  Tried $user:$pass"
    done
done

echo ""
echo "=== TEST 3: SQL Injection ==="
curl -s -o /dev/null -X POST "$HTTP_HOST/login" \
    -d "username=admin&password=' OR '1'='1"
curl -s -o /dev/null "$HTTP_HOST/search?q=' UNION SELECT * FROM users--"
curl -s -o /dev/null "$HTTP_HOST/search?q=1; DROP TABLE users;--"
echo "  SQLi payloads sent"

echo ""
echo "=== TEST 4: Path Traversal ==="
curl -s -o /dev/null "$HTTP_HOST/../../../../etc/passwd"
curl -s -o /dev/null "$HTTP_HOST/..%2f..%2f..%2fetc/passwd"
curl -s -o /dev/null "$HTTP_HOST/static/..%2f..%2f..%2fetc/shadow"
echo "  Path traversal payloads sent"

echo ""
echo "=== TEST 5: Command Injection ==="
curl -s -o /dev/null -X POST "$HTTP_HOST/admin" -d "cmd=;cat /etc/passwd"
curl -s -o /dev/null -X POST "$HTTP_HOST/admin" -d "search=;whoami"
echo "  Command injection payloads sent"

echo ""
echo "=== TEST 6: Vulnerability Scanning ==="
for path in /admin /phpmyadmin /.env /wp-admin /config.php /manager; do
    curl -s -o /dev/null "$HTTP_HOST$path"
done
echo "  Scanning paths probed"

echo ""
echo "=== TEST 7: XSS ==="
curl -s -o /dev/null "$HTTP_HOST/search?q=<script>alert(1)</script>"
curl -s -o /dev/null -X POST "$HTTP_HOST/admin" \
    -d "name=<img onerror=alert(1) src=x>"
echo "  XSS payloads sent"

echo ""
echo "=== DONE ==="
echo "Check dashboard at: $BACKEND/"
echo "Check events API: curl $BACKEND/api/events | python3 -m json.tool"
echo "Check stats API: curl $BACKEND/api/stats | python3 -m json.tool"
