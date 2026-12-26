#!/bin/zsh
MODEL="/Volumes/Lab/models/lmstudio/unsloth/Qwen4-35B-A3B-GGUF/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf"
[ -f "$MODEL" ] || { echo "Lab SSD locked or model missing"; exit 1; }
KEY=$(security find-generic-password -s qwen-llama-server -w) || exit 1
exec llama-server -m "$MODEL" \
  --load-mode mmap --lazy-mode on -ot per_layer_token_embd=CPU \
  -ngl 99 -fa on -c 32768 -ctk q8_0 -ctv q8_0 \
  --host 127.0.0.1 --port 8080 --api-key "$KEY" \
  --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0.0
