# Start  3.12 Linux image
FROM python:3.12-slim

# set /srv as the working directory inside the container
WORKDIR /srv

# copy only requirements.txt first. Docker caches the pip install layer
COPY requirements.txt .

# install all Python packages without storing pip cache files 
RUN pip install --no-cache-dir -r requirements.txt

# copy the application source code into /srv/app
COPY app /srv/app

# copy the local CISA KEV vulnerability catalog into /srv/data
COPY data /srv/data

# force Python to flush stdout/stderr so logs appear live in Docker
ENV PYTHONUNBUFFERED=1

# document that the web container listens on port 8000
EXPOSE 8000

# start Uvicorn serving FastAPI (app/main.py -> app) on all container interfaces
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]