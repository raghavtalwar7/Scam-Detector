# Second Look

Second Look checks messages for signs of a scam, explains what it found, and suggests what to do next.

## Run locally

With Python 3.12, install the dependencies and start the app.

```sh
pip install -r requirements.txt
uvicorn app.api:app --reload
```

Open `http://127.0.0.1:8000/` in your browser.

## Deploy to Render

1. In the Render dashboard, choose **New → Blueprint** and connect this GitHub repository.
2. Select the branch containing `render.yaml` and leave the Blueprint path set to `render.yaml`. Confirm that the Blueprint lists one web service on the **Free** plan, then choose **Deploy Blueprint**. [Render Blueprint setup](https://render.com/docs/infrastructure-as-code)
3. To enable Gemini analysis, open the web service's **Environment** page, add the variables below, then save and redeploy. With no API key, the app uses local rules.
4. Once the service is live, open its public URL to load the page and submit a sample message. Visit `/health` on the same URL and confirm it returns HTTP 200.

FastAPI serves the page at `/`, its CSS and JavaScript under `/static/`, and the detector at `POST /check`. Render supplies `PORT`, and `.python-version` selects Python 3.12. A free service sleeps after 15 minutes of inactivity, so the first request after a break may take about a minute. [Render Free plan limits](https://render.com/docs/free)

| Environment variable | When to set it |
| --- | --- |
| `GEMINI_API_KEY` | Set this in Render to enable Gemini analysis with a free-tier API key. |
| `LLM_PROVIDER` | Optional provider selector. Gemini is the supported provider and the default. |
