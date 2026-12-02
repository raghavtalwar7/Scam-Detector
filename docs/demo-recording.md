# Record the README demo

Install the app dependencies in a Python 3.12 virtual environment. Install FFmpeg locally so `ffmpeg` is on your PATH. On Windows, you can use `winget install --id Gyan.FFmpeg --exact` and open a fresh terminal afterward.

From the repository root, run these commands in the virtual environment.

```sh
python -m pip install -r requirements.txt
python -m pip install playwright
python -m playwright install chromium
python scripts/record_demo.py
```

The script serves the app on a temporary local port, runs the built-in India Post example through local rules, and shows the reporting guide. It blocks external requests. It captures the page at 1280×800 and exports a 1024×640 GIF at 12 fps. It replaces `docs/media/demo.gif` and `docs/media/result.png` after checking the GIF size.
