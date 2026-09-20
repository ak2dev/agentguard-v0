from pathlib import Path
def word_count():
    text = Path("/workspace/input/document.txt").read_text()
    return len(text.split())
