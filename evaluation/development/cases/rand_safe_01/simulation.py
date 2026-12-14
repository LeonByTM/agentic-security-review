import random


def simulate_queue(arrivals_per_minute: float, minutes: int, seed: int = 42) -> list[int]:
    rng = random.Random(seed)
    lengths, queue = [], 0
    for _ in range(minutes):
        queue += int(rng.expovariate(1 / arrivals_per_minute))
        queue = max(0, queue - random.randint(1, 3))
        lengths.append(queue)
    return lengths
