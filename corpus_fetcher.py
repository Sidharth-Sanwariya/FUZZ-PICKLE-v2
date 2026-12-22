import os
import hashlib
import json
import joblib
import torch
import torchvision.models as models
from sklearn.linear_model import LogisticRegression
from sklearn.datasets import load_iris
from huggingface_hub import snapshot_download
import shutil

CORPUS_DIR = "benign_corpus"
MANIFEST = []

def get_sha256(filepath):
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def add_to_manifest(filepath, source, framework):
    size_mb = os.path.getsize(filepath) / (1024 * 1024)
    if size_mb > 50:
        return
        
    file_hash = get_sha256(filepath)
    MANIFEST.append({
        "file": filepath,
        "source": source,
        "framework": framework,
        "size_mb": round(size_mb, 2),
        "sha256": file_hash
    })
    print(f"[+] Added {filepath} ({framework}) - {round(size_mb, 2)} MB")

def generate_local_models():
    print("[*] Generating local sklearn/joblib models...")
    os.makedirs(f"{CORPUS_DIR}/sklearn_joblib", exist_ok=True)
    
    # 1. sklearn LogisticRegression
    X, y = load_iris(return_X_y=True)
    clf = LogisticRegression(max_iter=200).fit(X, y)
    joblib_path = f"{CORPUS_DIR}/sklearn_joblib/logistic_regression.joblib"
    joblib.dump(clf, joblib_path)
    add_to_manifest(joblib_path, "locally generated", "sklearn")

    # 2. sklearn RandomForest
    from sklearn.ensemble import RandomForestClassifier
    rf = RandomForestClassifier(n_estimators=10).fit(X, y)
    rf_path = f"{CORPUS_DIR}/sklearn_joblib/random_forest.joblib"
    joblib.dump(rf, rf_path)
    add_to_manifest(rf_path, "locally generated", "sklearn")

def fetch_pytorch_models():
    print("[*] Fetching PyTorch models...")
    os.makedirs(f"{CORPUS_DIR}/pytorch", exist_ok=True)
    
    # 1. ResNet18
    resnet = models.resnet18(weights=models.ResNet18_Weights.DEFAULT)
    resnet_path = f"{CORPUS_DIR}/pytorch/resnet18.pth"
    torch.save(resnet.state_dict(), resnet_path)
    add_to_manifest(resnet_path, "torchvision", "pytorch")

    # 2. MobileNetV3
    mobilenet = models.mobilenet_v3_small(weights=models.MobileNet_V3_Small_Weights.DEFAULT)
    mobilenet_path = f"{CORPUS_DIR}/pytorch/mobilenet_v3_small.pth"
    torch.save(mobilenet.state_dict(), mobilenet_path)
    add_to_manifest(mobilenet_path, "torchvision", "pytorch")

def fetch_huggingface_models():
    print("[*] Fetching HuggingFace models (this may take a minute)...")
    os.makedirs(f"{CORPUS_DIR}/huggingface", exist_ok=True)
    
    models_to_download = [
        ("distilbert-base-uncased", "distilbert"),
        ("prajjwal1/bert-tiny", "bert-tiny")
    ]
    
    for model_id, folder_name in models_to_download:
        try:
            path = snapshot_download(
                repo_id=model_id, 
                allow_patterns=["*.safetensors", "*.json", "*.txt"],
                ignore_patterns=["*.bin", "*.h5", "*.msgpack"]
            )
            for root, _, files in os.walk(path):
                for file in files:
                    if file.endswith((".safetensors", ".json")):
                        filepath = os.path.join(root, file)
                        dest_path = f"{CORPUS_DIR}/huggingface/{folder_name}_{file}"
                        shutil.copy2(filepath, dest_path)
                        add_to_manifest(dest_path, f"HF: {model_id}", "huggingface")
        except Exception as e:
            print(f"[!] Failed to download {model_id}: {e}")

def main():
    os.makedirs(CORPUS_DIR, exist_ok=True)
    generate_local_models()
    fetch_pytorch_models()
    fetch_huggingface_models()
    
    print("[*] Adding real-world joblib files to manifest...")
    real_world_dir = f"{CORPUS_DIR}/malicious_pocs"
    if os.path.exists(real_world_dir):
        for file in os.listdir(real_world_dir):
            if file.endswith(".joblib"):
                filepath = os.path.join(real_world_dir, file)
                add_to_manifest(filepath, "HuggingFace real-world PoC", "joblib")
    
    with open(f"{CORPUS_DIR}/manifest.json", "w") as f:
        json.dump(MANIFEST, f, indent=4)
        
    print(f"\n[+] Corpus generation complete. Total files: {len(MANIFEST)}")
    print(f"[+] Manifest saved to {CORPUS_DIR}/manifest.json")

if __name__ == "__main__":
    main()
