# DoH Sentinel: AI-Powered DNS-over-HTTPS Threat Detection

DoH Sentinel is an advanced, real-time security analysis and intrusion detection system designed to inspect, identify, and mitigate malicious DNS-over-HTTPS (DoH) tunnels. The application combines high-performance asynchronous packet sniffing, advanced machine learning classification (Random Forest, XGBoost, LightGBM, Neural Networks), and SHAP (SHapley Additive exPlanations) model explainability with an interactive modern dashboard.

---

## 📂 Project Structure

```text
doh-sentinel/
├── backend/                  # FastAPI Application
│   ├── api/                  # API routers (websockets, simulation, traffic)
│   ├── core/                 # Packet sniffing engine (Scapy) and packet parser
│   ├── db/                   # Async database layer (SQLAlchemy + SQLite)
│   ├── models/               # ML inference, saved models, and training script
│   │   └── saved_models/     # Pre-trained models (XGBoost, Random Forest, LightGBM, NN)
│   ├── realtime/             # Real-time WebSocket broadcasting (heartbeat, stats)
│   ├── services/             # Background workers, SHAP service, traffic service
│   ├── utils/                # Loggers and utility modules
│   ├── app.py                # Main FastAPI entry point
│   ├── doh_sentinel.db       # SQLite local database (generated on startup)
│   └── requirements.txt      # Python dependencies for the backend
├── frontend/                 # React + Vite Client Dashboard
│   ├── src/                  # React components, pages, hooks, state, etc.
│   ├── public/               # Static assets
│   ├── index.html            # Main HTML entry point
│   ├── package.json          # Node.js dependencies and scripts
│   └── vite.config.js        # Vite build and proxy configurations
├── data/                     # Raw, processed, and split data for ML
├── notebooks/                # Jupyter Notebooks for analysis
├── scripts/                  # Utility scripts for data validation
├── requirements.txt          # Python dependencies (root copy)
└── .gitignore                # Git configuration for untracked files
```

---

## 🛠️ Prerequisites

Before setting up the project, make sure you have the following installed on your machine:

1. **Python (v3.10 or higher)**
   - Download from [python.org](https://www.python.org/downloads/)
   - Ensure you check **"Add Python to PATH"** during installation.

2. **Node.js (v18 or higher)** and **npm**
   - Download from [nodejs.org](https://nodejs.org/)

3. **Packet Sniffing Driver (OS Dependent)**
   - **Windows (CRITICAL):** Download and install **Npcap** from [npcap.com](https://npcap.com/). During installation, make sure to check **"Install Npcap in WinPcap API-compatible Mode"**. Without this, Scapy will fail to sniff packets.
   - **Linux:** Install `libpcap` (e.g., `sudo apt-get install libpcap-dev`). You may also need root permissions (`sudo`) or to grant capability to Python to sniff packets: `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python))`
   - **macOS:** Typically comes with libpcap built-in.

---

## 🚀 Setup & Execution Guide

Follow these steps to get both the Backend and Frontend running:

### Step 1: Clone the Repository
```bash
git clone <repository-url>
cd doh-sentinel
```

### Step 2: Configure & Run the Backend

1. **Create a Virtual Environment**
   Open a terminal in the project root directory and run:
   ```bash
   # Windows (Command Prompt)
   python -m venv venv
   
   # Windows (PowerShell)
   python -m venv venv
   
   # macOS/Linux
   python3 -m venv venv
   ```

2. **Activate the Virtual Environment**
   ```bash
   # Windows (Command Prompt)
   venv\Scripts\activate.bat
   
   # Windows (PowerShell)
   .\venv\Scripts\Activate.ps1
   
   # macOS/Linux
   source venv/bin/activate
   ```

3. **Install Dependencies**
   Ensure you have the virtual environment activated, then run:
   ```bash
   pip install -r backend/requirements.txt
   ```
   *Note: If the above fails or you prefer to use the root-level requirements list, run `pip install -r requirements.txt`.*

4. **Run the FastAPI Server**
   Navigate to the `backend` directory and start the server:
   ```bash
   cd backend
   python app.py
   ```
   Alternatively, you can run:
   ```bash
   uvicorn app:app --reload --port 8000
   ```
   
   The backend will start on **`http://localhost:8000`**. You can verify that it is online by visiting the Swagger UI documentation at **`http://localhost:8000/docs`**.

---

### Step 3: Configure & Run the Frontend

1. **Open a New Terminal** (leave the backend running in the previous terminal window).

2. **Navigate to the Frontend Directory**
   ```bash
   cd frontend
   ```

3. **Install Node Dependencies**
   ```bash
   npm install
   ```

4. **Start the Frontend Development Server**
   ```bash
   npm run dev
   ```

5. **Access the Dashboard**
   The application will run on **`http://localhost:5173`**. Open this address in your web browser. 
   
   *Vite is pre-configured to proxy all API requests to `http://localhost:8000` and WebSockets to `ws://localhost:8000` automatically.*

---

## 🧠 Machine Learning Engine & Data Pipeline

DoH Sentinel comes equipped with pre-trained models located in `backend/models/saved_models/`. 

### Available Models:
- **Random Forest (`random_forest.pkl`)**: Provides highly accurate tree-based classification.
- **XGBoost (`xgboost.pkl`)**: Gradient boosted trees optimized for tabular packet metrics.
- **LightGBM (`lightgbm.pkl`)**: High-performance, fast-inference gradient boosting.
- **Neural Network (`nn_model.h5`)**: Deep learning classification built using TensorFlow/Keras.
- **SHAP Explainer (`shap_explainer.pkl`)**: Used to calculate SHAP feature attributions on incoming packets in real-time, explaining exactly *why* a particular packet was flagged as DoH.

### Retraining the Models
If you have new processed CSV files in `data/processed` and want to retrain the ML classifiers:
1. Activate your virtual environment.
2. Run the training script:
   ```bash
   python backend/models/train.py
   ```
This will evaluate all 4 model architectures, output performance metrics (F1-score, Precision, Recall, AUC-ROC), save the best models, and recreate the feature importance and SHAP reference values inside the `saved_models` directory.

---

## 🛡️ Real-Time Packet Sniffing & Simulation

- **Physical Sniffing:** When the backend starts, Scapy initiates a thread to capture live network traffic from your primary network adapter. It parses incoming IPv4/IPv6, UDP/TCP, and DNS/TLS packets, extracting telemetry such as packet length, entropy, and inter-arrival time.
- **Simulation:** You can trigger test simulations using the frontend dashboard to stream realistic malicious/benign flows into the classifier without needing physical live threat traffic.
