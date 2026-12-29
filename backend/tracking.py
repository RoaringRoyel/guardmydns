"""Record runs in MLflow if it is installed; otherwise do nothing."""
import os

def log(name, params, metrics, files=()):
    try:
        import mlflow
    except ImportError:
        print("mlflow not installed: run not recorded")
        return
    mlflow.set_tracking_uri(os.getenv("MLFLOW_TRACKING_URI", "sqlite:///mlflow.db"))
    mlflow.set_experiment("dnsguard")
    with mlflow.start_run(run_name=name):
        mlflow.log_params(params)
        mlflow.log_metrics(metrics)
        for path in files:
            mlflow.log_artifact(path)
    print(f"recorded in MLflow as '{name}'")
