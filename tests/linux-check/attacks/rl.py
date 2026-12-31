"""Confirm the login rate limit with the DEFAULT (60/min): burst 130 concurrent sign-ins, expect 429s."""
import concurrent.futures as cf, collections, requests
B = "http://127.0.0.1:5200"
def one(i):
    try: return requests.post(B + "/api/auth/login", json={"username": "admin", "password": "x" + str(i)}, timeout=8).status_code
    except Exception: return "err"
with cf.ThreadPoolExecutor(max_workers=50) as ex:
    c = collections.Counter(ex.map(one, range(130)))
print(f"  default-limit login burst: {dict(c)}  {'429 seen -> limiter works' if 429 in c else 'NO 429**'}")
