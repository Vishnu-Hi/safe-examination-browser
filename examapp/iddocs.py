"""ID documents a candidate may show before the exam, and the format of each document's number.

Only the format is checked here (and the Aadhaar check digit). The full number is never stored:
HR sees the document type and a masked number (for example XXXX XXXX 1234), as the Aadhaar rules require.
"""
import re

TYPES = {"aadhaar": "Aadhaar card", "pan": "PAN card", "voter": "Voter ID card"}

# Verhoeff tables (the check digit used by Aadhaar numbers)
_D = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
      [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
      [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
      [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]
_P = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
      [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
      [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]


def verhoeff_ok(digits):
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def normalize(number):
    return re.sub(r"[\s\-]", "", str(number or "")).upper()


def check(doc_type, number):
    """(True, '') when the number has the right structure for that document, else (False, reason)."""
    n = normalize(number)
    if doc_type == "aadhaar":
        if not re.fullmatch(r"[2-9]\d{11}", n):
            return False, "An Aadhaar number has 12 digits and does not start with 0 or 1."
        if not verhoeff_ok(n):
            return False, "This is not a valid Aadhaar number. Check the digits on your card."
        return True, ""
    if doc_type == "pan":
        if not re.fullmatch(r"[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]", n):
            return False, "A PAN has 10 characters: 5 letters, 4 digits, 1 letter (like ABCPE1234F)."
        return True, ""
    if doc_type == "voter":
        if not re.fullmatch(r"[A-Z]{3}\d{7}", n):
            return False, "A Voter ID (EPIC) number has 3 letters followed by 7 digits (like ABC1234567)."
        return True, ""
    return False, "Choose Aadhaar card, PAN card or Voter ID card."


def masked(doc_type, number):
    n = normalize(number)
    if doc_type == "aadhaar":
        return "XXXX XXXX " + n[-4:]
    return "X" * (len(n) - 4) + n[-4:]
