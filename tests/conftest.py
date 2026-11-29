"""Fixtures compartidas. Todos los tests usan datos inventados y BD temporal."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

import pytest

from mybrokerbank.config import PRICES
from mybrokerbank.db import IN_MEMORY, connect
from mybrokerbank.domain.market import PriceCatalog


@pytest.fixture
def catalog() -> PriceCatalog:
    return PriceCatalog(PRICES)


@pytest.fixture
def db() -> Iterator[sqlite3.Connection]:
    connection = connect(IN_MEMORY)
    yield connection
    connection.close()
