# Run VisaSmart (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate
pip install -r requirements.txt
python -m playwright install
python -m streamlit run app.py
