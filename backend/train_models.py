from __future__ import annotations

from .config import settings
from .ml_model import HybridMLModel, generate_synthetic_dataset


def main() -> None:
    print(f"Generating synthetic dataset at {settings.dataset_path}...")
    generate_synthetic_dataset(settings.dataset_path, rows_per_class=320)
    model = HybridMLModel()
    metrics = model.train()
    print(f"Training complete. Model written to {settings.model_path}.")
    print(f"Classification accuracy on holdout split: {metrics['classification_accuracy']:.3f}")


if __name__ == "__main__":
    main()

