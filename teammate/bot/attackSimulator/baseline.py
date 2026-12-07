import requests
import time
import statistics

URL = "http://192.168.56.129:3000/api/Challenges"

TOTAL_REQUESTS = 20
REQUEST_INTERVAL = 1
REQUEST_TIMEOUT = 5

successful_times = []
failed_requests = 0

print("Starting normal traffic simulation...")
print(f"Target: {URL}")
print(f"Requests: {TOTAL_REQUESTS}")
print("-" * 50)

for i in range(TOTAL_REQUESTS):
    start = time.perf_counter()

    try:
        response = requests.get(URL, timeout=REQUEST_TIMEOUT)
        elapsed = (time.perf_counter() - start) * 1000

        if response.status_code == 200:
            successful_times.append(elapsed)
            print(
                f"Request {i + 1}: "
                f"HTTP {response.status_code} | "
                f"{elapsed:.2f} ms"
            )
        else:
            failed_requests += 1
            print(
                f"Request {i + 1}: "
                f"HTTP {response.status_code} | "
                f"FAILED"
            )

    except requests.RequestException as error:
        failed_requests += 1
        print(f"Request {i + 1}: FAILED | {error}")

    if i < TOTAL_REQUESTS - 1:
        time.sleep(REQUEST_INTERVAL)

print("\n--- Normal Traffic Results ---")
print(f"Total requests: {TOTAL_REQUESTS}")
print(f"Successful requests: {len(successful_times)}")
print(f"Failed requests: {failed_requests}")

if successful_times:
    print(f"Average latency: {statistics.mean(successful_times):.2f} ms")
    print(f"Minimum latency: {min(successful_times):.2f} ms")
    print(f"Maximum latency: {max(successful_times):.2f} ms")
else:
    print("No successful requests; latency statistics unavailable.")