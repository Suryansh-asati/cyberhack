# CyberShield

CyberShield provides a Tkinter launcher for the Instagram, X/Twitter, and
YouTube Selenium scrapers, with text and optional image moderation. Its reports
and scrape metadata are written as JSON/JSONL using Python's standard library.

## Requirements

- Python 3.10 or later.
- Google Chrome for the Selenium scrapers. Selenium Manager can obtain a
  compatible ChromeDriver on first use; an internet connection is required.
- Tesseract OCR is a separate system application required for image OCR.
  Install it and make `tesseract` available on `PATH`, or set `TESSERACT_EXE`
  to its executable path. The default OCR language is English.
- The GUI uses Python's built-in Tkinter. On some Linux distributions, install
  the OS package `python3-tk` if Tkinter is not included with Python.

## Install

### Windows PowerShell

```powershell
git clone https://github.com/Suryansh-asati/cyberhack.git
cd cyberhack

python -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, allow local scripts for the current process
with `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate
the environment again.

### Linux / macOS

```sh
git clone https://github.com/Suryansh-asati/cyberhack.git
cd cyberhack

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
```

## PyTorch and model downloads

The requirements file includes a compatible PyTorch version. Depending on your
operating system, CPU/GPU, and CUDA version, you may need to install or
reinstall PyTorch using the platform-specific command from the official
[PyTorch installation selector](https://pytorch.org/get-started/locally/).
Install the requirements first, then install the selected PyTorch build if it
differs from the default pip build.

The text detector uses the `unitary/toxic-bert` Hugging Face model by default.
Transformers downloads the model files automatically the first time model
inference runs; the download requires internet access and may take time. Model
weights are not included in this repository. Optional CLIP meme detection also
downloads its configured model on first use.

## Run

Start the GUI launcher:

```sh
python main.py
```

The scrapers can also be started individually with `python insta_final.py`,
`python twitter_scrape.py`, or `python youtube_scrape.py`. To try text detection
directly, run `python detection_model.py --text "text to classify"`.
The Instagram, X/Twitter, and YouTube scrapers require Chrome and a network
connection; authentication may require credentials or manual sign-in.

## Python dependencies

`requirements.txt` lists the external packages used by the project: PyTorch and
Transformers for model inference, Selenium for browser automation, Requests for
optional Gemini API calls, Pillow for image handling, and pytesseract for OCR.
Tesseract itself is an OS-level executable and is not installed by pip.

