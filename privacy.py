"""Hides personal data before a message is checked and saved.

Phone numbers, card numbers, e-mail names and secret codes never reach the
database. Names and addresses are not hidden, so the site asks people not to
paste them.
"""

import re

EMAIL_NAME = re.compile(r"(?<![/\w.+-])([\w.+-])[\w.+-]*@(?=[\w-]+\.)")
LONG_NUMBER = re.compile(r"(?<![\w./-])\+?\d(?:[ ()-]{0,2}\d){8,18}(?![\w-])")
SECRET_CODE = re.compile(
    r"\b((?:код\w*|пин\w*|пароль|code|pin|cvv|cvc|otp|password)(?:\s+is)?[\s:=—–-]{1,3})(\d{3,8})\b",
    re.IGNORECASE,
)


def _hide_digits(match):
    """Replace every digit except the last two: +996 555 123456 -> +*** *** ****56"""
    number = match.group()
    return re.sub(r"\d", "*", number[:-2]) + number[-2:]


def hide_personal_data(text):
    text = EMAIL_NAME.sub(r"\1***@", text)
    text = LONG_NUMBER.sub(_hide_digits, text)
    return SECRET_CODE.sub(lambda match: match.group(1) + "*" * len(match.group(2)), text)
