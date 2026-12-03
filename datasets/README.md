# Datasets

SentinelAI-WAF ships with an **original synthetic data generator**
(`generate_synthetic_dataset.py`) so the whole project trains and runs
end-to-end with zero external downloads. It procedurally builds benign and
malicious HTTP requests from small building blocks and mutation, producing
`synthetic_requests.csv` with columns:

```
method, path, query_string, body, user_agent, label
```

Labels: `benign, sql_injection, xss, command_injection, path_traversal, rfi, lfi, scanner_bot`

## Using a real-world dataset instead

If you want to train on public research datasets (e.g. CSIC 2010, a
CICIDS-derived HTTP extract, or ECML/PKDD HTTP logs) for a more rigorous
evaluation:

1. Download the dataset separately (not included in this repo for licensing
   and size reasons).
2. Write a small adapter script in this folder that maps the source
   dataset's columns into the same schema used above
   (`method, path, query_string, body, user_agent, label`).
3. Point `configs/settings.yaml -> paths.synthetic_dataset_file` at your
   generated CSV, or pass `--dataset` to the trainer:

```bash
python -m ai_engine.trainer --dataset datasets/csic2010_processed.csv
```

The rest of the pipeline (feature extraction, training, evaluation) is
dataset-agnostic and will work unchanged as long as the CSV schema matches.
