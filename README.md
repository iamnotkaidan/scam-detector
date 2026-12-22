# Scam Detector

A web app that checks suspicious messages. Paste an SMS, a chat message or an
e-mail, and the app shows a risk score, marks the dangerous words, explains every
scam trick it found and tells you what to do next.

Final project for the Python Programming course, group 5.

**Public link:** TODO: paste the address here after publishing

## What it does

- Checks messages in Russian and English, plus common phrases in Kyrgyz.
- Gives a risk score from 0 to 100: from 25 the message is suspicious, from 60 it is likely a scam.
- Inspects links: fake bank addresses, shortened links, look-alike letters, unusual site endings.
- Keeps a history of checks. Every browser sees only its own.
- Shows statistics: how many scams were found and which tricks are the most common.
- Hides phone numbers, card numbers, e-mail names and codes before saving.

## How it works

The detector uses rules. Each rule describes one trick, for example "asks for a code"
or "hurries you", and has a number of points. The score is the sum of the points of all
tricks found, but never more than 100. That is why the app can always explain its answer.

| File | What is inside |
|---|---|
| `app.py` | Flask pages, input checks, error pages |
| `detector.py` | Classes `Rule`, `LinkInspector`, `ScamDetector` and the list of rules |
| `database.py` | Class `Database` with all SQL queries |
| `privacy.py` | Hides personal data |
| `examples.py` | Invented messages for the "Try an example" links |
| `templates/`, `static/` | HTML pages and styles |
| `tests/` | Automatic tests |

### Database

SQLite, two connected tables. The file `instance/scam_detector.db` is created on the
first start and stays there after a restart.

```
checks                          findings
------                          --------
id  <-------------------------  check_id
visitor_id                      id
created_at                      code, title, reason
message                         evidence  (the words from the message)
score, level                    points
```

When a check is deleted, its findings are deleted too.

## How to run it

You need Python 3.10 or newer.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python app.py
```

macOS and Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Then open http://localhost:5000.

To run the tests on Windows:

```powershell
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest
```

## How to publish it

These steps are for a free [PythonAnywhere](https://www.pythonanywhere.com) account.
It keeps files on disk, so the SQLite database survives restarts.

1. Open a **Bash console** and run (put your own GitHub address):

   ```bash
   git clone https://github.com/YOUR_GITHUB_NAME/scam-detector.git
   mkvirtualenv --python=/usr/bin/python3.13 scam-detector
   pip install -r ~/scam-detector/requirements.txt
   ```

2. On the **Web** tab choose **Add a new web app**, **Manual configuration**, Python 3.13.
3. In the **Virtualenv** field enter `scam-detector`.
4. Open the **WSGI configuration file**, delete everything and paste:

   ```python
   import sys

   sys.path.insert(0, "/home/YOUR_USERNAME/scam-detector")

   from app import app as application
   ```

5. Press **Reload** and open `https://YOUR_USERNAME.pythonanywhere.com` on your phone.

A free web app switches off after one month if you do not extend it on the **Web** tab.
After new commits run `git pull` in the console and press **Reload**.

## Secrets

There are no passwords or keys in this repository. Flask needs a secret key for cookies:
the app takes it from the `SECRET_KEY` environment variable or creates a random one in
`instance/`. That folder is listed in `.gitignore`.

## Limits

The rules know only typical tricks. They were tried on 78 invented messages that they
had not seen before: 19 of 40 scams were caught, and 37 of 38 normal messages were left
alone. So a warning is worth taking seriously, but "no known tricks found" does not
prove that a message is safe. The missed tricks are the best source for new rules.

## Who did what

| Member | Part of the project |
|---|---|
| Zlata Shramko | TODO |
| Kamil Gyurler Ali | TODO |
| Adilet Zhaparkulov | TODO |
