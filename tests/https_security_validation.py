import ssl
import urllib.request
import urllib.error

BASE_URL = "https://127.0.0.1:5000"
context = ssl.create_default_context(
    cafile="certs/cert.pem"
)

print("=== GAMEGUARD HTTPS SECURITY TEST ===")

with urllib.request.urlopen(
    BASE_URL, context=context
) as response:
    assert response.status == 200
    print("HTTPS connection: PASS")
    print("TLS certificate verification: PASS")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=context),
    NoRedirect()
)

try:
    opener.open(BASE_URL + "/player")
    raise AssertionError("Unauthorized dashboard access")
except urllib.error.HTTPError as error:
    print("Dashboard response:", error.code)
    assert error.code in (301, 302, 303, 401, 403)
    print("Unauthorized access test: PASS")

print("=== TEST COMPLETED ===")
