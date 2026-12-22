"""Scam detection logic.

The detector works with rules. Every rule looks for one trick that scammers use
and gives the message some points. The more points, the more dangerous it is.
Because of this the app can always explain WHY a message looks like a scam.

Classes:
    Rule           one trick, described by search patterns and points
    LinkInspector  checks the web addresses inside a message
    ScamDetector   runs everything and returns a CheckResult
"""

import re
from dataclasses import dataclass
from difflib import SequenceMatcher

MAX_SCORE = 100
SUSPICIOUS_FROM = 25
SCAM_FROM = 60

# Up to 40 characters inside one sentence. Lets a pattern match
# "send me the code" as well as "send the secret code".
GAP = r"[^.!?\n]{0,40}?"


@dataclass(frozen=True)
class Finding:
    """One red flag found in a message."""

    code: str
    title: str
    reason: str
    evidence: str  # the exact words from the message
    points: int


@dataclass(frozen=True)
class CheckResult:
    """The full answer for one message."""

    text: str
    score: int
    level: str  # "low", "suspicious" or "scam"
    findings: list


class Rule:
    """One scam trick and the patterns that reveal it."""

    # "Never share your code" is good advice, not a trick. If one of these
    # words stands right before the match, the match does not count.
    NEGATION = re.compile(
        r"\b(?:не|никому|нельзя|never|not|don['’]?t|won['’]?t)\s+(?:\w+\s+){0,2}$"
        r"|\b(?:никогда|never)\b[^.,!?\n]{0,60}$",
        re.IGNORECASE,
    )

    def __init__(self, code, title, reason, points, patterns,
                 can_be_negated=False, unless=None, ignore_case=True):
        self.code = code
        self.title = title
        self.reason = reason
        self.points = points
        self.can_be_negated = can_be_negated
        flags = re.IGNORECASE if ignore_case else 0
        self.patterns = [re.compile(pattern, flags) for pattern in patterns]
        self.unless = re.compile(unless, re.IGNORECASE) if unless else None

    def check(self, text):
        """Return a Finding, or None if the trick is not in the text."""
        for pattern in self.patterns:
            match = pattern.search(text)
            while match:
                if not self._is_harmless(text, match):
                    return Finding(self.code, self.title, self.reason,
                                   match.group().strip(), self.points)
                match = pattern.search(text, match.start() + 1)
        return None

    def _is_harmless(self, text, match):
        if self.can_be_negated and self.NEGATION.search(text[:match.start()]):
            return True
        if self.unless:
            nearby = text[max(0, match.start() - 40):match.end() + 30]
            return bool(self.unless.search(nearby))
        return False


class LinkInspector:
    """Finds web addresses in a message and checks if they look fake."""

    LINK = re.compile(
        r"https?://[^\s<>\"']+|\b(?:[\w-]+\.)+[^\W\d_]{2,}(?:/[^\s<>\"']*)?",
        re.IGNORECASE,
    )
    IP_ADDRESS = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")

    SHORTENERS = {
        "bit.ly", "tinyurl.com", "goo.su", "clck.ru", "cutt.ly", "is.gd",
        "t.ly", "rb.gy", "ow.ly", "shorturl.at", "vk.cc", "u.to",
    }
    RISKY_ENDINGS = {
        "xyz", "top", "click", "icu", "tk", "ml", "ga", "cf", "gq", "buzz",
        "cam", "monster", "vip", "rest", "sbs", "cfd",
    }
    # Name that scammers like to copy -> addresses that really belong to it.
    OFFICIAL_SITES = {
        "mbank": ("mbank.kg", "mbank.pl"),
        "optimabank": ("optimabank.kg", "optimabank.gr"),
        "demirbank": ("demirbank.kg",),
        "bakaibank": ("bakai.kg",),
        "whatsapp": ("whatsapp.com", "whatsapp.net"),
        "telegram": ("telegram.org", "telegram.me"),
        "instagram": ("instagram.com",),
        "facebook": ("facebook.com", "facebookmail.com"),
        "google": ("google.com", "google.kg", "google.ru"),
        "paypal": ("paypal.com",),
        "netflix": ("netflix.com",),
        "apple": ("apple.com",),
        "lalafo": ("lalafo.kg",),
        "dhl": ("dhl.com",),
    }
    # mbank.kg/login is normal, but shop-login.com is a separate, unknown site.
    BAIT_WORDS = re.compile(
        r"(?:^|-)(?:pay|payment|oplata|login|verify|secure|support|bonus|gift|priz|"
        r"dostavka|delivery|post|vote|refund)(?:-|$)"
    )
    # Digits that replace letters: paypa1.com, g00gle.com
    LOOKALIKE_DIGITS = str.maketrans("0135", "oles")

    def inspect(self, text):
        """Return a list of findings, at most one of each kind."""
        findings = {}
        for match in self.LINK.finditer(text):
            link = match.group().rstrip(".,;:!?)»")
            for finding in self._check_link(link):
                findings.setdefault(finding.code, finding)
        return list(findings.values())

    def _check_link(self, link):
        address = re.sub(r"^https?://", "", link, flags=re.IGNORECASE)
        address = re.split(r"[/?#]", address)[0].lower()
        host = address.split("@")[-1].split(":")[0]

        if "@" in address:
            yield Finding(
                "link_at", "Link hides its real address",
                f"Everything before the @ sign is a decoy. The link really opens {host}.",
                link, 35)
        if self.IP_ADDRESS.fullmatch(host):
            yield Finding(
                "link_ip", "Link uses numbers instead of a name",
                "Real companies use a normal site name, not an IP address.",
                link, 35)
            return
        if host.startswith("xn--") or ".xn--" in host or self._mixes_alphabets(host):
            yield Finding(
                "link_letters", "Link uses look-alike letters",
                "Letters from different alphabets are mixed to copy a real address.",
                link, 45)
        if host.removeprefix("www.") in self.SHORTENERS:
            yield Finding(
                "link_short", "Shortened link",
                "A short link hides which site it will open.",
                link, 20)
        if host.rsplit(".", 1)[-1] in self.RISKY_ENDINGS:
            yield Finding(
                "link_ending", "Unusual site ending",
                f"Addresses ending in .{host.rsplit('.', 1)[-1]} are cheap and often used for fake sites.",
                link, 20)
        if any("-" in label and self.BAIT_WORDS.search(label) for label in host.split(".")):
            yield Finding(
                "link_bait", "Site name made to look official",
                "Words like pay, login or delivery with a hyphen are typical for fake sites.",
                link, 25)
        brand = self._copied_brand(host)
        if brand:
            official = self.OFFICIAL_SITES[brand][0]
            yield Finding(
                "link_brand", "Link copies a known name",
                f"The address looks like {brand}, but the official site is {official}.",
                link, 50)

    @staticmethod
    def _mixes_alphabets(host):
        return any(
            re.search(r"[a-z]", label) and re.search(r"[а-яёңөү]", label)
            for label in host.split(".")
        )

    def _copied_brand(self, host):
        """Return the name this address imitates, or None."""
        words = re.split(r"[.-]", host)
        for brand, sites in self.OFFICIAL_SITES.items():
            if any(host == site or host.endswith("." + site) for site in sites):
                return None
        for brand in self.OFFICIAL_SITES:
            if any(self._looks_like(word, brand) for word in words):
                return brand
        return None

    def _looks_like(self, word, brand):
        letters = word.translate(self.LOOKALIKE_DIGITS)
        if brand in (word.strip("0123456789"), letters):
            return True
        if len(brand) < 7:  # short names appear inside normal words by accident
            return False
        return brand in letters or SequenceMatcher(None, letters, brand).ratio() >= 0.88


RULES = [
    Rule(
        "secret_code", "Asks for a code, PIN or card details",
        "Banks, couriers and officials never ask for these. Whoever has the code can take your money or account.",
        60,
        [
            rf"\b(?:сообщ(?:и|ите|айте|ить)|назов(?:и|ите)|назвать|продикту(?:й|йте)|продиктовать"
            rf"|пришл(?:и|ите)|прислать|отправ(?:ь|ьте|ить)|скин(?:ь|ьте)|скаж(?:и|ите)|перешл(?:и|ите))\b"
            rf"{GAP}\b(?:код(?:а|ы)?|cvv|cvc|пин(?:-?код)?|pin(?:-?код)?|парол[ья]|(?:данные|реквизиты|номер) карты"
            rf"|(?:цифр\w*|номер|число) из (?:смс|sms|сообщения))\b",
            rf"\b(?:введите|укажите|заполните)\b{GAP}\b(?:cvv|cvc|пин-?код|pin-?код|карту|(?:данные|данными|реквизиты|номер) карты)\b",
            rf"\b(?:send|tell|give|share|forward|text (?:me|us|your)|reply with)\b{GAP}"
            rf"\b(?:code|pin|cvv|cvc|password|otp|(?:card|bank|account) (?:number|details))\b",
            rf"\b(?:enter|provide|confirm)\b{GAP}\b(?:cvv|cvc|pin|(?:card|bank|account) (?:number|details))\b",
            rf"\b(?:код|пароль|пин|карта\w* номер)\w*{GAP}\b(?:айт|жөнөт|жибер)\w*",
        ],
        can_be_negated=True,
        unless=r"promo|referral|discount|homework|project|github|python|домашк|проект|программ",
    ),
    Rule(
        "safe_account", "Mentions a “safe account”",
        "There is no such thing. Your money goes straight to the scammer.",
        60,
        [r"\b(?:безопасн|резервн|защищ[её]нн)\w+ сч[её]т\w*", r"\bsafe account\b"],
    ),
    Rule(
        "remote_app", "Wants you to install an app",
        "Remote control apps and .apk files let a stranger use your phone and your bank app.",
        45,
        [r"\b(?:any ?desk|team ?viewer|rust ?desk)\b", r"[\w-]*\.apk\b"],
        can_be_negated=True,
    ),
    Rule(
        "relative", "A relative in trouble or with a new number",
        "Scammers pretend to be family. Call the person on the number you already have.",
        35,
        [
            rf"\b(?:мам|пап|бабушк|бабул|дедушк|сын|доч)\w*\b[^!?\n]{{0,60}}?"
            rf"(?:попал\w* в (?:аварию|беду|дтп)|(?:разбил|сломал|потерял)\w* телефон|нов\w+ номер|нужны деньги|в полиции|в больнице)",
            rf"\b(?:mom|mum|dad|grandma|grandpa)\b[^!?\n]{{0,60}}?"
            rf"(?:new number|(?:broke|lost) my phone|accident|in trouble)",
        ],
    ),
    Rule(
        "easy_money", "Promises easy money",
        "Nobody can guarantee profit. After small payouts you will be asked to invest your own money.",
        35,
        [
            r"\bгарантированн\w+ (?:доход|прибыл|заработ)\w*",
            r"\bпассивн\w+ доход\w*",
            rf"\b(?:доход|зараб\w+|получа\w+){GAP}(?:в день|ежедневно|без вложений|без опыта|на дому)",
            rf"\bудво(?:им|ить|йте|и)\b{GAP}(?:деньги|вклад|депозит|капитал)",
            rf"\b(?:став|пиши|писать|лайка|оставля)\w*{GAP}\b(?:оценк|лайк|отзыв)\w*",
            r"\d+\s*сом\w*\s+за\s+(?:кажд\w+\s+)?(?:отзыв|лайк|просмотр)\w*",
            r"\bguaranteed (?:income|profit|returns?)\b",
            rf"\b(?:инвестиру|вложи|вкладыва)\w*{GAP}(?:крипт|бирж|акци|трейдинг)\w*",
            r"\bпревра[тщ]\w+ в \d+",
            r"\d+\s?% в (?:день|неделю|месяц)\b",
            rf"\binvest\w*\b{GAP}\b(?:crypto\w*|bitcoin|forex)\b",
            r"\bdouble your (?:money|investment|deposit|bitcoin)\b",
            rf"\b(?:earn|make)\b{GAP}\d{GAP}\b(?:per|a|every) day\b",
        ],
    ),
    Rule(
        "prize", "Promises a prize or free money",
        "You cannot win a draw that you did not enter, and strangers do not give money away.",
        30,
        [
            r"\bвы (?:\w+ )?(?:выиграли|стали победител\w+)",
            r"\bваш\w* (?:номер\w* )?(?:выигра\w+|выигрыш\w*|приз\w*)",
            rf"\bпоздравля\w+{GAP}(?:выигр\w+|приз\w*)",
            r"\byou(?:['’]ve| have)? (?:just )?won\b",
            r"\byou(?:['’]re| are) (?:the|our|a) (?:lucky )?winner\b",
            r"\bclaim your (?:prize|reward|gift)\b",
            r"\bутуп алды\w*",
            rf"\b(?:вам|ваш\w*)\b{GAP}\bнаследств\w*",
            rf"\byour?\b{GAP}\binheritance\b",
            rf"\b(?:selected|approved|chosen) for\b{GAP}\b(?:grant|prize|reward|gift)\b",
            r"\b(?:bitcoin|btc|crypto|eth|cash) giveaway\b",
            rf"\bdonate\b{GAP}\bto you\b",
        ],
    ),
    Rule(
        "advance_fee", "Asks you to pay a fee first",
        "Paying a commission, insurance or delivery fee to receive money or a parcel is a classic trap.",
        30,
        [
            rf"\b(?:оплат(?:и|ите|ить)|внес(?:и|ите|ти)|заплат(?:и|ите|ить))\b{GAP}"
            rf"\b(?:комисси|предоплат|пошлин|страхов|сбор|доставк|взнос|оформлени|таможн)\w*",
            rf"\bpay\b{GAP}\b(?:fee|customs|deposit|shipping|delivery)\b",
            rf"\b(?:предоплат|комисси)\w*{GAP}(?:страхов|кредит|за[её]м|доставк|на карту)\w*",
            r"\b(?:parcel|package|delivery)\b[^\n]{0,80}?\bpay\b(?! on delivery)",
            r"\bgift cards?\b",
        ],
        can_be_negated=True,
    ),
    Rule(
        "blackmail", "Threatens to publish something about you",
        "The sender almost never has any video or files. Do not pay and do not answer.",
        45,
        [
            rf"\b(?:recorded|filmed|hacked) you\w*{GAP}\b(?:camera|webcam|video|device|phone)\b",
            rf"\b(?:взломал|записал)\w*{GAP}(?:камер|видео|устройств|переписк)\w*",
        ],
    ),
    Rule(
        "recovery", "Promises to return stolen money",
        "Scammers often target the same victim twice. The police and banks do not charge for help.",
        35,
        [
            rf"\b(?:верн[её]м|вернуть|возврат)\w*{GAP}(?:деньги|денег|средств)\w*[^!?\n]{{0,60}}?\b(?:мошенник|юрист)\w*",
            rf"\brecover\b{GAP}\b(?:lost|stolen)\b{GAP}\b(?:money|funds|crypto|bitcoin)\b",
        ],
    ),
    Rule(
        "vote", "Asks you to vote for someone",
        "Fake contests are used to steal WhatsApp and Telegram accounts.",
        30,
        [
            rf"\bпроголосу\w+{GAP}(?:за мо\w+|племянни\w+|доч\w+|реб[её]н\w+|сын\w*)",
            rf"\bvote for my\b",
        ],
    ),
    Rule(
        "secrecy", "Tells you to keep it secret",
        "Scammers do not want you to ask your family or your bank for advice.",
        30,
        [
            rf"\bне (?:говори|рассказыва|сообща)\w*{GAP}(?:об этом|звонке|разговоре|родственник\w*|родным|родителям|банку)",
            r"\bне клади(?:те)? трубку",
            r"\b(?:do not|don['’]?t) tell (?:the bank|your (?:family|bank|parents))\b",
            r"\bkeep (?:this|it) (?:a )?secret\b",
            r"\b(?:do not|don['’]?t) hang up\b",
        ],
    ),
    Rule(
        "secrecy", "Tells you to keep it secret",
        "Scammers do not want you to ask your family or your bank for advice.",
        30,
        [
            r"\bникому\b[^.!?\n]{0,20}?\bне (?:говори|рассказыва|сообща)\w*",
            r"\b(?:do not|don['’]?t) tell anyone\b",
        ],
        # "Do not tell anyone this code" is what a real bank writes.
        unless=r"\b(?:код|парол|пин|code|pin|password)",
    ),
    Rule(
        "payout", "Offers a payout or a loan without checks",
        "Check payouts and loans only on the official site of the bank or ministry.",
        25,
        [
            rf"\b(?:положен|полага|начислен|доступн)\w*{GAP}(?:выплат|компенсаци|субсиди)\w*",
            r"\bполучател\w+ (?:помощи|выплат|субсиди)\w*",
            r"\bвыплат\w+ (?:от )?(?:президент|государств)\w*",
            rf"\b(?:кредит|за[её]м|займ)\w*{GAP}без (?:залога|справок|проверок|поручител\w+)",
            r"\bльготн\w+ (?:кредит|за[её]м|займ)\w*",
            rf"\bмамлекет\w*{GAP}(?:акча|жардам)\w*",
            rf"\byou (?:are|may be) (?:eligible|entitled)\b{GAP}(?:payment|compensation|refund|grant)",
            rf"\bloan\b{GAP}\b(?:no|without) (?:credit check|collateral|documents)",
        ],
    ),
    Rule(
        "official", "Pretends to be a bank or an official",
        "Anyone can write this. Hang up or stop replying, then call the official number yourself.",
        25,
        [
            r"\bслужб\w+ безопасности",
            # Only the singular: "сотрудникам банка" is part of normal bank warnings.
            rf"\b(?:сотрудник|сотрудница|представитель|специалист|следователь)\b{GAP}"
            rf"\b(?:банк|нацбанк|полици|мвд|гкнб|налогов|прокуратур)\w*",
            rf"\b(?:вас беспокоит|вам звон\w+|звоню из|звонят из|пишу из|я из)\b{GAP}"
            rf"\b(?:банк|нацбанк|полици|милици|мвд|гкнб|налогов|прокуратур|следственн|комитет)\w*",
            r"\b(?:уголовн\w+ дел\w+|проходите свидетел\w+)",
            r"\b(?:fraud|security) (?:department|team|officer)\b",
            r"\bthis is (?:your bank|the police|the tax office)\b",
        ],
    ),
    Rule(
        "threat", "Scares you about your account or phone",
        "Fear makes people act without thinking. Check your account in the official app.",
        25,
        [
            rf"\b(?:карт|сч[её]т|аккаунт|номер)\w*{GAP}(?:за)?блокир\w+",
            rf"\b(?:карт|сч[её]т|аккаунт|номер|профил|whatsapp|ватсап|telegram|телеграм)\w*{GAP}(?:отключ[её]н|отключат|приостановлен|удал[её]н)\w*",
            r"\b(?:сим|sim)\W?карт\w*[^.!?\n]{0,20}?\bистека\w*",
            rf"\b(?:компьютер|телефон|устройств)\w*{GAP}(?:вирус|заражен|взломан)\w*",
            rf"\b(?:computer|phone|device)\b{GAP}\b(?:virus|infected|hacked)\b",
            r"\bподозрительн\w+ (?:операци|перевод|активност|вход)\w*",
            r"\bна ваше имя\b[^.!?\n]{0,40}?\b(?:кредит|за[её]м|займ)\w*",
            rf"\bпродл\w+{GAP}\b(?:договор|сим|sim)\w*",
            rf"\b(?:account|card|profile|sim)\b{GAP}\b(?:blocked|suspended|locked|disabled|limited|deactivated|deleted|closed)\b",
            r"\b(?:unusual|suspicious) (?:activity|sign-?in|login|transaction)\b",
            rf"\bкарта\w*{GAP}бөгөттөл\w*",
        ],
    ),
    Rule(
        "wrong_transfer", "Says money was sent to you by mistake",
        "Check your balance in the bank app. If the money is real, ask the bank to return it.",
        35,
        [
            r"\b(?:случайно|ошибочно|по ошибке)\b[^.!?\n]{0,20}?\b(?:перев[её]л|перевела|отправил|скинул|закинул)\w*",
            r"\b(?:перев[её]л|перевела|отправил|скинул|закинул)\w*[^.!?\n]{0,30}?\b(?:случайно|ошибочно|по ошибке)\b",
            r"\b(?:accidentally|by mistake) (?:sent|transferred)\b",
            rf"\bsent (?:you )?{GAP}\b(?:by mistake|accidentally)\b",
        ],
    ),
    Rule(
        "borrow", "Asks to borrow money",
        "Hacked WhatsApp accounts are used to ask friends for money. Call the person first.",
        25,
        [
            rf"\b(?:займ(?:и|ите)|одолж(?:и|ите)|одолжить|занять)\b{GAP}(?:\d{{3,}}|\bденьг\w*|\bсом\w*)",
            r"\bвыруч(?:и|ите|ить)\b[^\n]{0,30}?\d{3,}",
            rf"\b(?:lend|borrow)\b{GAP}(?:\d{{2,}}|\bmoney\b)",
        ],
        can_be_negated=True,
    ),
    Rule(
        "money_request", "Asks you to send money",
        "Before you send anything, call the person and ask them directly.",
        20,
        [
            rf"\b(?:перевед(?:и|ите)|перевести|перечисл(?:и|ите)|отправ(?:ь|ьте)|скин(?:ь|ьте))\b"
            rf"{GAP}(?:\bденьг\w*|\bсом(?:ов|а)?\b|\bруб\w*|\bдоллар\w*|\$|\bна (?:\w+ )?(?:карту|сч[её]т)\b)",
            rf"\b(?:send|transfer|wire)\b{GAP}(?:\bmoney\b|\bfunds\b|\$\s?\d|\busd\b|\bsoms?\b|\bbitcoin\b|\b(?:usdt|btc|eth)\b)",
            rf"\bакча\w*{GAP}\b(?:которуңуз|которуп|жөнөтүңүз)",
        ],
        can_be_negated=True,
    ),
    Rule(
        "urgency", "Hurries you",
        "Rushing people is the oldest trick. A real bank or shop will wait.",
        15,
        [
            r"\b(?:срочно|немедленно|прямо сейчас|последний шанс|только сегодня)\b",
            r"\bв течение \d+\s*(?:мин|час)\w*",
            r"\b(?:immediately|urgent(?:ly)?|right now|last chance|act now|today only)\b",
            r"\bwithin \d+ (?:minutes?|hours?)\b",
            r"\b(?:шашылыш|тез арада)\b",
        ],
    ),
    Rule(
        "other_chat", "Moves you to another chat",
        "In a private chat the site where you met cannot protect you.",
        15,
        [
            rf"\b(?:напиши|напишите|пиши|пишите|свяжитесь|перейдите)\b{GAP}"
            rf"\b(?:telegram|телеграм\w*|whatsapp|ватсап\w*|вотсап\w*|личку)\b",
            rf"\b(?:message|contact|write|text)\b{GAP}\b(?:on|via|in) (?:telegram|whatsapp)\b",
        ],
    ),
    Rule(
        "open_link", "Pushes you to open a link",
        "Open the site or app yourself instead of using a link from a message.",
        10,
        [
            rf"\b(?:перейд|пройд|нажм|кликн)\w+{GAP}ссылк\w*",
            r"\b(?:click|tap) (?:here|(?:on )?(?:the|this) link)\b",
            r"\bfollow (?:the|this) link\b",
            rf"\bшилтеме\w*{GAP}(?:бас|өт)\w*",
        ],
        can_be_negated=True,
    ),
    Rule(
        "shouting", "Shouts at you",
        "Capital letters and many exclamation marks are there to create stress.",
        10,
        [r"!{3,}", r"(?:\b[A-ZА-ЯЁ]{3,}\b[\s,!]+){3,}"],
        ignore_case=False,
    ),
]


class ScamDetector:
    """Checks a message with all rules and calculates the risk score."""

    def __init__(self, rules=None, link_inspector=None):
        self.rules = RULES if rules is None else rules
        self.link_inspector = link_inspector or LinkInspector()

    def check(self, text):
        found = {}
        for rule in self.rules:
            finding = rule.check(text)
            if finding:
                found.setdefault(finding.code, finding)  # count every trick once
        findings = list(found.values()) + self.link_inspector.inspect(text)
        # Show red flags in the same order as they appear in the message.
        findings.sort(key=lambda finding: text.find(finding.evidence))
        score = min(MAX_SCORE, sum(finding.points for finding in findings))
        return CheckResult(text, score, self.level_for(score), findings)

    @staticmethod
    def level_for(score):
        if score >= SCAM_FROM:
            return "scam"
        if score >= SUSPICIOUS_FROM:
            return "suspicious"
        return "low"


def highlight(text, evidence_list):
    """Split text into (part, label) pairs so a page can mark the red flags.

    The label is the position of the red flag in evidence_list, starting at "1".
    Two red flags in the same words get one label: "4, 5". Normal text gets None.
    """
    spans = []
    for number, evidence in enumerate(evidence_list, start=1):
        start = text.find(evidence)
        if evidence and start != -1:
            spans.append((start, start + len(evidence), number))

    parts, position = [], 0
    for start, end, number in sorted(spans, key=lambda span: (span[0], -span[1])):
        if parts and end <= position:  # these words are marked already
            marked_text, label = parts[-1]
            parts[-1] = (marked_text, f"{label}, {number}")
            continue
        start = max(start, position)  # two red flags can overlap
        if start > position:
            parts.append((text[position:start], None))
        parts.append((text[start:end], str(number)))
        position = end
    if position < len(text):
        parts.append((text[position:], None))
    return parts
