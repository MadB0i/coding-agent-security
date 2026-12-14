# Cloud GPU Training & GGUF Release Guide

Step-by-step instructions to fine-tune `Qwen/Qwen2.5-Coder-3B-Instruct` on `MadB0i/coding-agent-security-dataset` using free cloud GPUs (Kaggle or Google Colab) and publish quantized GGUF models to `MadB0i/coding-agent-security-3b-GGUF`.

---

## Step 0: Upload the Staged Dataset First (Local)

After inspecting the staged files in `./hf_release_dataset/` (`train.jsonl`, `val.jsonl`, `test.jsonl`, `README.md`), publish the dataset to Hugging Face Hub:

```powershell
hf repo create MadB0i/coding-agent-security-dataset --repo-type dataset --exist-ok
hf upload MadB0i/coding-agent-security-dataset ./hf_release_dataset . --repo-type dataset
```

---

## Option A: Run on Kaggle (Recommended — Free T4 / P100 16GB)

1. Go to **Kaggle** -> **Code** -> **New Notebook** -> **File** -> **Import Notebook** and upload `notebooks/train_coding_agent_security_3b_gguf.ipynb`.
2. In the right-hand **Notebook Options** sidebar:
   - **Accelerator**: Select **GPU T4 x2** (or **GPU P100**).
   - **Internet**: Toggle **On** (required to install `unsloth` and pull `Qwen/Qwen2.5-Coder-3B-Instruct` + dataset).
3. Add your Hugging Face write token as a Kaggle Secret:
   - Top menu -> **Add-ons** -> **Secrets** -> **Add Secret**.
   - Label: `HF_TOKEN`
   - Value: your Hugging Face write token (`hf_...`)
   - Ensure the checkbox next to `HF_TOKEN` is **enabled** for this notebook.
4. Run **Cells 1 through 7** in order:
   - Leave `PUSH_TO_HUB = False` in Cell 1 on your first pass so you can inspect the **Base 3B vs. Fine-Tuned 3B** metrics table, **Quality Gate** in Cell 6, and **4-case live GGUF smoke test** in Cell 7.
5. Once Cell 6 Quality Gate and Cell 7 GGUF smoke test pass:
   - Set `"PUSH_TO_HUB": True` in Cell 1 (or set `CONFIG["PUSH_TO_HUB"] = True` before running Cell 8), re-run **Cell 8** to upload `coding-agent-security-3b-Q4_K_M.gguf`, `coding-agent-security-3b-Q8_0.gguf`, `Modelfile`, and `README.md` to `MadB0i/coding-agent-security-3b-GGUF`.

---

## Option B: Run on Google Colab (Free T4 16GB)

1. Open [Google Colab](https://colab.research.google.com/) -> **Upload notebook** -> select `notebooks/train_coding_agent_security_3b_gguf.ipynb`.
2. Go to **Runtime** -> **Change runtime type** -> Hardware accelerator: **T4 GPU**.
3. Add your Hugging Face token to Colab Secrets:
   - Click the **Key (Secrets)** icon in the left sidebar.
   - Add a secret named `HF_TOKEN` with your Hugging Face write token and toggle **Notebook access** ON.
4. Run **Cells 1 through 7** (`PUSH_TO_HUB = False` by default), inspect Cell 6 & Cell 7 outputs, then set `CONFIG["PUSH_TO_HUB"] = True` and run **Cell 8** to publish to `MadB0i/coding-agent-security-3b-GGUF`.

---

## Step 3: Post-Upload Local Verification

Once Cell 8 finishes uploading to Hugging Face, verify the live GGUF repository and run the local 4-case smoke test from your local workspace:

```powershell
.venv\Scripts\python.exe scripts\verify_cloud_gguf.py
```

Or pull and run directly in Ollama:

```powershell
ollama run hf.co/MadB0i/coding-agent-security-3b-GGUF:Q4_K_M
```
