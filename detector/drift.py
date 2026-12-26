"""Is this network anything like the ones that the model was trained on?

If not, its judgement is worth less, and somebody should know. This compares the numbers of the
connections that are seen here with those from the training, with the population stability index
(PSI): 0 means the same, and above 0.25 is usually called a big change.
"""

from typing import Any

import numpy as np
from numpy.typing import NDArray

BIG = 0.25
ENOUGH = 1000  # with fewer connections, every network looks strange
MEMORY = 20_000  # older connections slowly stop counting
STEPS = 10


def shares(numbers: NDArray[np.float32], steps: list[NDArray]) -> NDArray[np.float64]:
    """For each number, how many connections lie between two steps."""
    return np.array(
        [np.bincount(np.searchsorted(edges, numbers[:, i]), minlength=STEPS) for i, edges in enumerate(steps)], float
    )


class Drift:
    def __init__(self, card: dict[str, Any]) -> None:
        self.names, self.steps = (
            card["numbers"],
            [np.array(card["steps"][name], np.float32) for name in card["numbers"]],
        )
        self.known = np.array([card["shares"][name] for name in card["numbers"]])
        self.counts, self.seen = np.zeros_like(self.known), 0

    def add(self, numbers: NDArray[np.float32]) -> None:
        self.counts *= max(0.0, 1 - len(numbers) / MEMORY)
        self.counts += shares(numbers, self.steps)
        self.seen += len(numbers)

    def result(self) -> list[tuple[str, float]] | None:
        """The numbers that are very different here, the strangest first. None if it's too early to say."""
        if self.seen < ENOUGH:
            return None
        here = self.counts / self.counts.sum(1, keepdims=True) + 1e-3
        known = self.known + 1e-3
        index = ((here - known) * np.log(here / known)).sum(1)
        return [(self.names[i], round(float(index[i]), 2)) for i in np.argsort(-index) if index[i] > BIG]
