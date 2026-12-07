
import requests
import time
import threading
import statistics
from concurrent.futures import ThreadPoolExecutor

TARGET_URL = "http://192.168.56.129:3000/api/Challenges"

DURATION = 15
MAX_WORKERS = 4
REQUESTS_PER_SECOND = 2

lock = threading.Lock()

response_times = []
status_codes = []
errors = []

start_time = time.monotonic()
stop_time = start_time + DURATION


def send_request():
    while time.monotonic() < stop_time:
        request_start = time.perf_counter()

        try:
            response = requests.get(TARGET_URL, timeout=5)

            elapsed = (time.perf_counter() - request_start) * 1000

            with lock:
                response_times.append(elapsed)
                status_codes.append(response.status_code)

        except requests.RequestException as error:
            with lock:
                errors.append(str(error))

        time.sleep(1 / REQUESTS_PER_SECOND)


def main():
    print("Starting controlled HTTP load test...")
    print(f"Duration: {DURATION} seconds")
    print(f"Workers: {MAX_WORKERS}")
    print(f"Maximum configured request rate: "
          f"{MAX_WORKERS * REQUESTS_PER_SECOND} requests/second")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [
            executor.submit(send_request)
            for _ in range(MAX_WORKERS)
        ]

        for future in futures:
            future.result()

    print("\n--- Test Results ---")
    print(f"Total requests: {len(status_codes) + len(errors)}")
    print(f"Successful HTTP responses: "
          f"{sum(200 <= code < 300 for code in status_codes)}")
    print(f"HTTP errors: "
          f"{sum(code >= 400 for code in status_codes)}")
    print(f"Connection errors/timeouts: {len(errors)}")

    if response_times:
        print(f"Average response time: "
              f"{statistics.mean(response_times):.2f} ms")
        print(f"Maximum response time: "
              f"{max(response_times):.2f} ms")


if __name__ == "__main__":
    main()
