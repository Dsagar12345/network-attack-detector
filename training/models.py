"""The three models that compete: a random forest, a dense network and a 1D-CNN.

All of them get the same treatment: every connection is also shown as if its network were
faster or slower. Otherwise they learn how far away the attacker's computer was.
"""

import numpy as np
import torch
from sklearn.ensemble import RandomForestClassifier
from torch import nn

from detector.connections import BACK, FIN, PSH, RST, SYN
from detector.features import AROUND, CONNECTION, NAMES

from .days import TRAINED

TIMES = [i for i, name in enumerate(NAMES) if name == "seconds" or "gap" in name]
ALONE = list(range(len(CONNECTION)))  # the numbers of one connection, without what happened around it


def stretch(rows, chance, spread=1.5):
    """A random factor for each connection. Two thirds of them are between 0.2 and 4.5."""
    return np.exp(chance.normal(0, spread, rows)).astype(np.float32)[:, None]


class Forest:
    """200 decision trees that vote."""

    def __init__(self, columns=None, trees=200, stretched=True):
        self.columns, self.stretched = columns or list(range(len(NAMES))), stretched
        self.trees = RandomForestClassifier(trees, min_samples_leaf=3, max_samples=0.6, n_jobs=-1, random_state=0)

    def train(self, data):
        numbers = data["numbers"].copy()
        if self.stretched:
            numbers[:, TIMES] *= stretch(len(numbers), np.random.default_rng(0))
        self.trees.fit(numbers[:, self.columns], data["family"], data["weight"])
        return self

    def ask(self, data):
        sure = np.zeros((len(data["numbers"]), len(TRAINED)), np.float32)
        for at in range(0, len(sure), 200_000):
            sure[at : at + 200_000, self.trees.classes_] = self.trees.predict_proba(
                data["numbers"][at : at + 200_000, self.columns]
            )
        return sure


class Scale(nn.Module):
    """Counts and times spread over many powers of ten, so the networks see their logarithm."""

    def __init__(self, columns):
        super().__init__()
        self.register_buffer("columns", torch.tensor(columns))
        self.register_buffer("unit", torch.tensor([1000.0 if i in TIMES else 1.0 for i in columns]))  # milliseconds
        self.register_buffer("mean", torch.zeros(len(columns)))
        self.register_buffer("spread", torch.ones(len(columns)))

    def learn(self, numbers):
        logs = torch.log1p(numbers[:, self.columns] * self.unit)
        self.mean, self.spread = logs.mean(0), logs.std(0).clamp(min=0.05)

    def forward(self, numbers):
        return ((torch.log1p(numbers[:, self.columns] * self.unit) - self.mean) / self.spread).clamp(-5, 5)


class Dense(nn.Module):
    """A plain neural network that sees the same numbers as the forest."""

    def __init__(self):
        super().__init__()
        self.scale = Scale(list(range(len(NAMES))))
        self.layers = nn.Sequential(
            nn.Linear(len(NAMES), 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, len(TRAINED)),
        )

    def forward(self, numbers, sizes, gaps, flags):
        return self.layers(self.scale(numbers))


class Convolution(nn.Module):
    """A 1D-CNN that looks at the first 32 packets one after the other, and at what happened around the connection."""

    def __init__(self):
        super().__init__()
        self.scale = Scale([NAMES.index(name) for name in AROUND])
        self.register_buffer("bits", torch.tensor([SYN, FIN, RST, PSH]))
        self.look = nn.Sequential(
            nn.Conv1d(8, 32, 3, padding=1),
            nn.ReLU(),
            nn.Conv1d(32, 64, 3, padding=1),
            nn.ReLU(),
            nn.MaxPool1d(2),
            nn.Conv1d(64, 64, 3, padding=1),
            nn.ReLU(),
        )
        self.decide = nn.Sequential(
            nn.Dropout(0.2), nn.Linear(128 + len(AROUND), 64), nn.ReLU(), nn.Linear(64, len(TRAINED))
        )

    def picture(self, sizes, gaps, flags):
        """Eight rows of 32 numbers: is there a packet, from whom, how big, how long after the last, and four flags."""
        there = (flags > 0) | (sizes > 0)
        side = torch.where(torch.bitwise_and(flags, BACK) > 0, -1.0, 1.0) * there
        size, gap = torch.log1p(sizes.float()) / 7.3, torch.log1p(gaps * 1000) / 7.0
        return torch.stack(
            [
                there.float(),
                side,
                size * side,
                gap,
                *((torch.bitwise_and(flags, bit) > 0).float() for bit in self.bits),
            ],
            1,
        )

    def forward(self, numbers, sizes, gaps, flags):
        seen = self.look(self.picture(sizes, gaps, flags))
        return self.decide(torch.cat([seen.amax(2), seen.mean(2), self.scale(numbers)], 1))


class Network:
    """Trains one of the two networks above, and asks it."""

    def __init__(self, kind, epochs=6, batch=1024, rate=2e-3):
        self.kind, self.epochs, self.batch, self.rate = kind, epochs, batch, rate

    def tensors(self, data, rows):
        return (
            torch.from_numpy(data["numbers"][rows]),
            torch.from_numpy(data["sizes"][rows].astype(np.int32)),
            torch.from_numpy(data["gaps"][rows]),
            torch.from_numpy(data["flags"][rows].astype(np.int32)),
        )

    def train(self, data):
        torch.manual_seed(0)
        chance, many = np.random.default_rng(0), len(data["family"])
        self.network = self.kind()
        self.network.scale.learn(torch.from_numpy(data["numbers"]))
        truth, weight = torch.from_numpy(data["family"].astype(np.int64)), torch.from_numpy(data["weight"])
        optimizer = torch.optim.AdamW(self.network.parameters(), self.rate, weight_decay=1e-2)
        schedule = torch.optim.lr_scheduler.OneCycleLR(
            optimizer, self.rate, total_steps=self.epochs * (many // self.batch) + 1
        )
        self.network.train()
        for _ in range(self.epochs):
            order = chance.permutation(many)
            for at in range(0, many - self.batch + 1, self.batch):
                rows = order[at : at + self.batch]
                numbers, sizes, gaps, flags = self.tensors(data, rows)
                factor = torch.from_numpy(stretch(self.batch, chance))
                numbers[:, TIMES] *= factor
                loss = nn.functional.cross_entropy(
                    self.network(numbers, sizes, gaps * factor, flags),
                    truth[rows],
                    reduction="none",
                    label_smoothing=0.02,
                )
                optimizer.zero_grad()
                (loss * weight[rows]).mean().backward()
                optimizer.step()
                schedule.step()
        self.network.eval()
        return self

    def ask(self, data):
        with torch.no_grad():
            return np.concatenate(
                [
                    self.network(*self.tensors(data, slice(at, at + 50_000))).softmax(1).numpy()
                    for at in range(0, len(data["numbers"]), 50_000)
                ]
            )


MODELS = {
    "Random forest": Forest,
    "Dense network (DNN)": lambda: Network(Dense),
    "1D-CNN": lambda: Network(Convolution),
    "Random forest, each connection on its own": lambda: Forest(ALONE),
}
