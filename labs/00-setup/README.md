# Lab 0: Setup

Install the package in editable mode with its dev extras using
`python3 -m pip install -e ".[dev]"` (Python 3.12 or newer), then run the
whole test suite with `pytest`; add `-m "not slow"` to skip the slow tests.
To add a lab, create `src/cipherlab/<topic>/` for the reusable code, put its
tests (published test vectors first, then a check against a reference
library) in `tests/test_<topic>.py`, and make a `labs/NN-<name>/` folder with
a README covering what the tool does, what it assumes, what it cannot do and
which studies use it, plus any experiments that write to `labs/NN-<name>/out/`
from a fixed seed. CI runs `pytest` on every push and pull request.
