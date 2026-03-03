import random

def calculate_risk(request_count, accessed_honeypot=False):
    """
    Calculates risk score based on:
    - Request frequency
    - Honeypot access
    """

    risk = 0

    # High request burst
    if request_count > 20:
        risk += 50

    if request_count > 40:
        risk += 30

    # Honeypot access = high suspicion
    if accessed_honeypot:
        risk += 70

    # Small randomness to simulate AI behavior
    risk += random.randint(0, 10)

    return risk