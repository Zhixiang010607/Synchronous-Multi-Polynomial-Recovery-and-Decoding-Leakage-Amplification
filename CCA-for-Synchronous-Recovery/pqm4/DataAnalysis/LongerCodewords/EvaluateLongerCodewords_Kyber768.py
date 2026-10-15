from pathlib import Path
import argparse
import csv
import numpy as np
import matplotlib.pyplot as plt


secret_map = {
    (0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0): (-2, -2, -2),
    (1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0): (-2, -2, -1),
    (1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0): (-2, -2, 0),
    (0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0): (-2, -2, 1),
    (0, 1, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 1): (-2, -2, 2),
    (1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1): (-2, -1, -2),
    (1, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 1): (-2, -1, -1),
    (0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1): (-2, -1, 0),
    (0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1): (-2, -1, 1),
    (1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1): (-2, -1, 2),
    (1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1): (-2, 0, -2),
    (1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1): (-2, 0, -1),
    (0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 0): (-2, 0, 0),
    (0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0): (-2, 0, 1),
    (1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0): (-2, 0, 2),
    (1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0): (-2, 1, -2),
    (1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 1, 1, 0, 0): (-2, 1, -1),
    (0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0): (-2, 1, 0),
    (0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0): (-2, 1, 1),
    (1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1): (-2, 1, 2),
    (1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1): (-2, 2, -2),
    (1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1): (-2, 2, -1),
    (0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1): (-2, 2, 0),
    (0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 0, 0, 1): (-2, 2, 1),
    (1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1): (-2, 2, 2),
    (0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0): (-1, -2, -2),
    (0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0): (-1, -2, -1),
    (1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 1, 0, 0): (-1, -2, 0),
    (1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0): (-1, -2, 1),
    (0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1): (-1, -2, 2),
    (0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1): (-1, -1, -2),
    (0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1): (-1, -1, -1),
    (1, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1): (-1, -1, 0),
    (1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1): (-1, -1, 1),
    (0, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1): (-1, -1, 2),
    (0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1): (-1, 0, -2),
    (1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1): (-1, 0, -1),
    (1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0): (-1, 0, 0),
    (0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0): (-1, 0, 1),
    (0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0): (-1, 0, 2),
    (0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0): (-1, 1, -2),
    (1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0): (-1, 1, -1),
    (1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0): (-1, 1, 0),
    (0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0): (-1, 1, 1),
    (0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1): (-1, 1, 2),
    (0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1): (-1, 2, -2),
    (1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1): (-1, 2, -1),
    (1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 1): (-1, 2, 0),
    (0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 1): (-1, 2, 1),
    (0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1): (-1, 2, 2),
    (1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0): (0, -2, -2),
    (0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0): (0, -2, -1),
    (0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0): (0, -2, 0),
    (1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0): (0, -2, 1),
    (1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1): (0, -2, 2),
    (1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1): (0, -1, -2),
    (0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 1): (0, -1, -1),
    (0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1): (0, -1, 0),
    (1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1): (0, -1, 1),
    (1, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 1, 1): (0, -1, 2),
    (0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1): (0, 0, -2),
    (0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1): (0, 0, -1),
    (0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0): (0, 0, 0),
    (1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0): (0, 0, 1),
    (1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0): (0, 0, 2),
    (0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0): (0, 1, -2),
    (0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0): (0, 1, -1),
    (1, 0, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0): (0, 1, 0),
    (1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 1, 0): (0, 1, 1),
    (0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1): (0, 1, 2),
    (0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1): (0, 2, -2),
    (0, 1, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1): (0, 2, -1),
    (1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 1): (0, 2, 0),
    (1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 1): (0, 2, 1),
    (0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1): (0, 2, 2),
    (1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0): (1, -2, -2),
    (1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0): (1, -2, -1),
    (0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0): (1, -2, 0),
    (0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0): (1, -2, 1),
    (1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 1, 1): (1, -2, 2),
    (1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1): (1, -1, -2),
    (1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1): (1, -1, -1),
    (0, 0, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1): (1, -1, 0),
    (0, 1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 1, 1, 1): (1, -1, 1),
    (1, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1): (1, -1, 2),
    (1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1): (1, 0, -2),
    (1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1): (1, 0, -1),
    (0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0): (1, 0, 0),
    (0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0): (1, 0, 1),
    (1, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0): (1, 0, 2),
    (1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0): (1, 1, -2),
    (0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0): (1, 1, -1),
    (0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0): (1, 1, 0),
    (1, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 0): (1, 1, 1),
    (1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1): (1, 1, 2),
    (1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1): (1, 2, -2),
    (0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1): (1, 2, -1),
    (0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 1): (1, 2, 0),
    (1, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0, 1, 0, 1, 0, 1, 1): (1, 2, 1),
    (1, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1): (1, 2, 2),
    (0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0): (2, -2, -2),
    (1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 1, 1, 1, 0): (2, -2, -1),
    (1, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 1, 0): (2, -2, 0),
    (0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0): (2, -2, 1),
    (0, 1, 1, 1, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1): (2, -2, 2),
    (0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 1, 0, 1): (2, -1, -2),
    (1, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 1, 1): (2, -1, -1),
    (1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 1, 1): (2, -1, 0),
    (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1): (2, -1, 1),
    (0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1): (2, -1, 2),
    (0, 1, 1, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 1): (2, 0, -2),
    (1, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 1): (2, 0, -1),
    (1, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0): (2, 0, 0),
    (0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0): (2, 0, 1),
    (0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0): (2, 0, 2),
    (0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0): (2, 1, -2),
    (1, 1, 0, 1, 1, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0): (2, 1, -1),
    (1, 0, 0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0): (2, 1, 0),
    (0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 1, 1, 1, 1, 0): (2, 1, 1),
    (0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 1, 0, 1, 1, 0, 0, 1, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1): (2, 1, 2),
    (1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1): (2, 2, -2),
    (1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1): (2, 2, -1),
    (0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 1, 1, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 1): (2, 2, 0),
    (0, 0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1): (2, 2, 1),
    (1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 1): (2, 2, 2)
}

pattern_by_secret = {secret: pattern for pattern, secret in secret_map.items()}
secret_candidate_patterns = np.array(list(secret_map.keys()), dtype=np.int8)
secret_candidate_values = np.array(list(secret_map.values()), dtype=np.int8)


BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = Path(__file__).resolve().parent.parent / "Datasets" / "Kyber768Dataset_longer_codewords"
REFERENCE_DIR = Path(__file__).resolve().parent.parent / "random_secret_key_Kyber768_20"
EXPERIMENT_RESULT_DIR = Path(__file__).resolve().parent / "ExperimentResult"
OUTPUT_CSV = EXPERIMENT_RESULT_DIR / "kyber768_secret_recovery_result_longer_codewords_keys1_to_10.csv"
FIGURES_DIR = Path(__file__).resolve().parent / "Figures"
PEAK_PLOT = FIGURES_DIR / "kyber768_longer_codewords_keys1_to_10_m1_minus_m0_local_maxima.png"

DEFAULT_COLLECTED_TRACES_PER_CHOSEN_CIPHERTEXT = 100
DEFAULT_USED_TRACES_PER_CHOSEN_CIPHERTEXT = 30
CHOSEN_CIPHERTEXT_COUNT = 40
KEY_COUNT = 10
KYBER_N = 256
KYBER_K = 3

TRACE_COUNT = 1000
ATTACK_SAMPLE_COUNT = 8500
PLOT_LEN = 8400
INTERVAL_COUNT = 256
LEFT_EXTRA = 6
RIGHT_EXTRA = 6

LOCAL_MAX_START = 60
LOCAL_MAX_END = 8205
LOCAL_MAX_CYCLE_SIZE = 16
LOCAL_MAX_REGULAR_DISTANCE = 11
LOCAL_MAX_CYCLE_END_DISTANCE = 20

LDA_EPSILON = 1e-12


def load_traces(path):
    data = np.load(path)
    if data.ndim != 2:
        raise ValueError(f"{path} is not a 2D trace array, shape={data.shape}")
    return data


def center_traces(traces):
    return traces - np.mean(traces, axis=1, keepdims=True)


def select_cycle_peaks(d):
    plot_len = min(PLOT_LEN, len(d))
    d_plot = d[:plot_len]

    candidate_peaks = []
    peak_search_end = min(LOCAL_MAX_END, plot_len - 2)
    for idx in range(max(LOCAL_MAX_START, 1), peak_search_end + 1):
        if d_plot[idx] > d_plot[idx - 1] and d_plot[idx] >= d_plot[idx + 1]:
            candidate_peaks.append(idx)

    base_selected_peaks = []
    for idx in sorted(candidate_peaks, key=lambda peak_idx: d_plot[peak_idx], reverse=True):
        is_far_enough = all(
            abs(idx - selected_idx) >= LOCAL_MAX_REGULAR_DISTANCE
            for selected_idx in base_selected_peaks
        )
        if is_far_enough:
            base_selected_peaks.append(idx)

    base_selected_peaks = sorted(base_selected_peaks)

    selected_peaks = []
    for idx in base_selected_peaks:
        if len(selected_peaks) == 0:
            selected_peaks.append(idx)
            continue

        position_in_cycle = len(selected_peaks) % LOCAL_MAX_CYCLE_SIZE
        required_distance = (
            LOCAL_MAX_CYCLE_END_DISTANCE
            if position_in_cycle == LOCAL_MAX_CYCLE_SIZE - 1
            else LOCAL_MAX_REGULAR_DISTANCE
        )

        if idx - selected_peaks[-1] >= required_distance:
            selected_peaks.append(idx)

    selected_peaks = np.array(selected_peaks, dtype=int)
    required_peak_count = INTERVAL_COUNT * 2

    print("Base local maxima count :", len(base_selected_peaks))
    print("Local maxima count      :", len(selected_peaks))
    return selected_peaks[:required_peak_count]


def interval_bounds(interval_peaks, interval_idx, trace_len):
    left_peak = int(interval_peaks[2 * interval_idx])
    right_peak = int(interval_peaks[2 * interval_idx + 1])
    interval_start = max(0, left_peak - LEFT_EXTRA)
    interval_end = min(trace_len - 1, right_peak + RIGHT_EXTRA)
    return interval_start, interval_end


def load_reference_key(key_index):
    path = REFERENCE_DIR / f"secret_key_coefficients_{key_index - 1:02d}.csv"
    coeffs = [[0 for _ in range(KYBER_N)] for _ in range(KYBER_K)]

    with path.open(newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        for row in reader:
            poly_index = int(row["poly_index"])
            coeff_index = int(row["coeff_index"])
            if poly_index >= KYBER_K:
                continue
            coeffs[poly_index][coeff_index] = int(row["coefficient"])

    return coeffs


def plot_m1_minus_m0_with_peaks(d, interval_peaks, output_path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plot_len = min(PLOT_LEN, len(d))
    d_plot = d[:plot_len]
    visible_peaks = interval_peaks[interval_peaks < plot_len]

    plt.figure(figsize=(700, 7))
    plt.plot(np.arange(plot_len), d_plot, linewidth=0.8, label="m1 - m0")
    plt.scatter(
        visible_peaks,
        d_plot[visible_peaks],
        s=12,
        c="red",
        label=f"selected local maxima ({len(visible_peaks)})",
        zorder=3,
    )
    plt.xlabel("sample index")
    plt.ylabel("mean difference")
    plt.title("Kyber768 profiling mean difference and selected local maxima")
    plt.legend(loc="best")
    plt.tight_layout()
    plt.savefig(output_path, dpi=200)
    plt.close()
    print("Peak plot saved to:", output_path, flush=True)


def prepare_lda_templates(profiling_0, profiling_1, peak_plot_path=None, plot_function=None):
    profiling_0 = profiling_0[:TRACE_COUNT, :]
    profiling_1 = profiling_1[:TRACE_COUNT, :]
    profiling_0 = center_traces(profiling_0)
    profiling_1 = center_traces(profiling_1)

    m0 = np.mean(profiling_0, axis=0)
    m1 = np.mean(profiling_1, axis=0)
    d = m1 - m0
    interval_peaks = select_cycle_peaks(d)
    if peak_plot_path is not None:
        (plot_function or plot_m1_minus_m0_with_peaks)(d, interval_peaks, peak_plot_path)

    required_peak_count = INTERVAL_COUNT * 2
    if len(interval_peaks) < required_peak_count:
        raise ValueError(
            f"Need at least {required_peak_count} local maxima, "
            f"but only found {len(interval_peaks)}. Peak plot was saved for debugging."
        )

    interval_models = []
    for interval_idx in range(INTERVAL_COUNT):
        interval_start, interval_end = interval_bounds(
            interval_peaks,
            interval_idx,
            profiling_0.shape[1],
        )

        profiling_0_interval = profiling_0[:, interval_start:interval_end + 1]
        profiling_1_interval = profiling_1[:, interval_start:interval_end + 1]

        mean0 = np.mean(profiling_0_interval, axis=0)
        mean1 = np.mean(profiling_1_interval, axis=0)
        var0 = np.var(profiling_0_interval, axis=0, ddof=1)
        var1 = np.var(profiling_1_interval, axis=0, ddof=1)
        lda_weights = (mean1 - mean0) / (var0 + var1 + LDA_EPSILON)

        interval_models.append((interval_start, interval_end, mean0, mean1, lda_weights))

    return interval_models


def recover_message_from_traces(attacking_traces, interval_models, return_costs=False):
    attacking_traces = attacking_traces[:, :ATTACK_SAMPLE_COUNT]
    attacking_traces = center_traces(attacking_traces)
    attack_mean = np.mean(attacking_traces, axis=0)

    recovered_bits = []
    bit_costs = []
    for interval_start, interval_end, mean0, mean1, lda_weights in interval_models:
        attack_vec = attack_mean[interval_start:interval_end + 1]
        attack_score = float(np.dot(attack_vec, lda_weights))
        m0_score = float(np.dot(mean0, lda_weights))
        m1_score = float(np.dot(mean1, lda_weights))
        cost0 = (attack_score - m0_score) ** 2
        cost1 = (attack_score - m1_score) ** 2
        bit_costs.append((cost0, cost1))
        recovered_bits.append(0 if cost0 <= cost1 else 1)

    if return_costs:
        return recovered_bits, np.asarray(bit_costs, dtype=np.float64)
    return recovered_bits


def hamming_distance(left, right):
    return sum(left_bit != right_bit for left_bit, right_bit in zip(left, right))


def closest_secret_pair(pattern):
    pattern_array = np.asarray(pattern, dtype=np.int8)
    distances = np.count_nonzero(secret_candidate_patterns != pattern_array, axis=1)
    best_index = int(np.argmin(distances))
    return tuple(int(value) for value in secret_candidate_values[best_index]), int(distances[best_index])


def closest_secret_pairs(patterns):
    pattern_matrix = np.asarray(patterns, dtype=np.int8)
    distances = np.count_nonzero(
        pattern_matrix[:, None, :] != secret_candidate_patterns[None, :, :],
        axis=2,
    )
    best_indices = np.argmin(distances, axis=1)
    best_distances = distances[np.arange(pattern_matrix.shape[0]), best_indices]
    best_pairs = [
        tuple(int(value) for value in secret_candidate_values[index])
        for index in best_indices
    ]
    return best_pairs, best_distances.astype(int)


def soft_decode_codewords(message_costs):
    costs = np.asarray(message_costs, dtype=np.float64)
    scores = np.zeros((KYBER_N, secret_candidate_patterns.shape[0]), dtype=np.float64)
    for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
        scores += costs[ct_index][:, secret_candidate_patterns[:, ct_index]]
    best_indices = np.argmin(scores, axis=1)
    return [
        tuple(int(value) for value in secret_candidate_values[index])
        for index in best_indices
    ]


def recover_key_from_traces(traces, collected_traces_per_chosen_ciphertext, used_traces_per_chosen_ciphertext, interval_models):
    required_traces = CHOSEN_CIPHERTEXT_COUNT * collected_traces_per_chosen_ciphertext
    if traces.shape[0] < required_traces:
        raise ValueError(
            f"Trace array has {traces.shape[0]} traces, "
            f"but {required_traces} are required."
        )
    if used_traces_per_chosen_ciphertext > collected_traces_per_chosen_ciphertext:
        raise ValueError(
            f"used_traces_per_chosen_ciphertext={used_traces_per_chosen_ciphertext} "
            f"cannot be larger than collected_traces_per_chosen_ciphertext={collected_traces_per_chosen_ciphertext}."
        )

    recovered_messages = []
    message_costs = []
    for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
        start = ct_index * collected_traces_per_chosen_ciphertext
        block_end = start + collected_traces_per_chosen_ciphertext
        traces_block = traces[start:block_end, :]
        selected_traces = traces_block[:used_traces_per_chosen_ciphertext, :]
        recovered_bits, bit_costs = recover_message_from_traces(
            selected_traces, interval_models, return_costs=True
        )
        recovered_messages.append(recovered_bits)
        message_costs.append(bit_costs)

    pattern_matrix = np.array(recovered_messages, dtype=np.int8).T
    _, distances = closest_secret_pairs(pattern_matrix)
    recovered_pairs = soft_decode_codewords(message_costs)
    corrected_patterns = int(np.count_nonzero(distances))
    total_hamming_distance = int(np.sum(distances))
    max_hamming_distance = int(np.max(distances))

    return recovered_pairs, recovered_messages, corrected_patterns, total_hamming_distance, max_hamming_distance


def recover_key_from_trace_file(trace_path, collected_traces_per_chosen_ciphertext, used_traces_per_chosen_ciphertext, interval_models):
    traces = load_traces(trace_path)
    return recover_key_from_traces(
        traces,
        collected_traces_per_chosen_ciphertext,
        used_traces_per_chosen_ciphertext,
        interval_models,
    )


def compare_recovered_messages_to_reference(recovered_messages, reference_key):
    message_correct_bits = [0 for _ in range(CHOSEN_CIPHERTEXT_COUNT)]
    message_total_bits = [0 for _ in range(CHOSEN_CIPHERTEXT_COUNT)]
    missing_reference_patterns = 0

    for coeff_index in range(KYBER_N):
        reference_secret = tuple(reference_key[poly_index][coeff_index] for poly_index in range(KYBER_K))
        expected_pattern = pattern_by_secret.get(reference_secret)
        if expected_pattern is None:
            missing_reference_patterns += 1
            continue

        for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
            message_total_bits[ct_index] += 1
            if recovered_messages[ct_index][coeff_index] == expected_pattern[ct_index]:
                message_correct_bits[ct_index] += 1

    message_accuracies = []
    for correct_bits, total_bits in zip(message_correct_bits, message_total_bits):
        if total_bits == 0:
            message_accuracies.append(0.0)
        else:
            message_accuracies.append(correct_bits / total_bits)

    return {
        "message_correct_bits": message_correct_bits,
        "message_total_bits": message_total_bits,
        "message_accuracies": message_accuracies,
        "message_average_accuracy": sum(message_accuracies) / len(message_accuracies),
        "missing_reference_patterns": missing_reference_patterns,
    }


def compare_recovered_to_reference(recovered_pairs, reference_key):
    correct_coefficients = 0
    correct_by_poly = [0 for _ in range(KYBER_K)]

    for coeff_index, recovered_secret in enumerate(recovered_pairs):
        all_polys_correct = True
        for poly_index in range(KYBER_K):
            if recovered_secret[poly_index] == reference_key[poly_index][coeff_index]:
                correct_by_poly[poly_index] += 1
            else:
                all_polys_correct = False
        if all_polys_correct:
            correct_coefficients += 1

    total_pairs = KYBER_N
    total_individual = KYBER_K * KYBER_N
    correct_individual = sum(correct_by_poly)

    metrics = {
        "correct_coefficients": correct_coefficients,
        "total_coefficients": total_pairs,
        "coefficient_accuracy": correct_coefficients / total_pairs,
        "correct_individual_coefficients": correct_individual,
        "total_individual_coefficients": total_individual,
        "individual_accuracy": correct_individual / total_individual,
    }
    for poly_index, correct_count in enumerate(correct_by_poly):
        metrics[f"correct_poly{poly_index}"] = correct_count
    return metrics


def write_results(rows, output_csv):
    fieldnames = [
        "secret_key_index",
        "trace_file",
        "collected_traces_per_chosen_ciphertext",
        "used_traces_per_chosen_ciphertext",
        "key_success",
        "key_success_rate",
        "correct_coefficients",
        "total_coefficients",
        "coefficient_accuracy",
        "correct_individual_coefficients",
        "total_individual_coefficients",
        "individual_accuracy",
        "corrected_patterns",
        "average_hamming_distance",
        "max_hamming_distance",
        "missing_reference_patterns",
        "message_average_bit_accuracy",
    ]

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    with output_csv.open("w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def build_result_row(key_index, trace_path, collected_traces_per_chosen_ciphertext, used_traces_per_chosen_ciphertext, recovered_pairs, recovered_messages, corrected_patterns, total_hamming_distance, max_hamming_distance, reference_key):
    metrics = compare_recovered_to_reference(recovered_pairs, reference_key)
    message_metrics = compare_recovered_messages_to_reference(recovered_messages, reference_key)

    message_columns = {
        "missing_reference_patterns": message_metrics["missing_reference_patterns"],
        "message_average_bit_accuracy": message_metrics["message_average_accuracy"],
    }
    for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
        message_number = ct_index + 1
        message_columns[f"message{message_number}_correct_bits"] = message_metrics["message_correct_bits"][ct_index]
        message_columns[f"message{message_number}_total_bits"] = message_metrics["message_total_bits"][ct_index]
        message_columns[f"message{message_number}_bit_accuracy"] = message_metrics["message_accuracies"][ct_index]

    return {
        "secret_key_index": key_index,
        "trace_file": trace_path.name,
        "collected_traces_per_chosen_ciphertext": collected_traces_per_chosen_ciphertext,
        "used_traces_per_chosen_ciphertext": used_traces_per_chosen_ciphertext,
        "key_success": 1 if metrics["correct_coefficients"] == KYBER_N else 0,
        "key_success_rate": "",
        "corrected_patterns": corrected_patterns,
        "average_hamming_distance": total_hamming_distance / KYBER_N,
        "max_hamming_distance": max_hamming_distance,
        **metrics,
        **message_columns,
    }


def run_recovery(collected_traces_per_chosen_ciphertext, used_traces_per_chosen_ciphertext, output_csv, peak_plot):
    print("Building peak plot before secret recovery...", flush=True)
    profiling_0 = load_traces(DATASET_DIR / "profiling0_kyber768.npy")
    profiling_1 = load_traces(DATASET_DIR / "profiling1_kyber768.npy")
    interval_models = prepare_lda_templates(profiling_0, profiling_1, peak_plot)
    print("Peak plot and templates are ready; starting secret recovery.", flush=True)

    rows = []
    for key_index in range(1, KEY_COUNT + 1):
        trace_path = DATASET_DIR / f"secretkey{key_index}_kyber768.npy"
        if not trace_path.exists():
            print(f"Skipping missing trace file: {trace_path}")
            continue

        traces = load_traces(trace_path)
        reference_key = load_reference_key(key_index)
        recovered_pairs, recovered_messages, corrected_patterns, total_hamming_distance, max_hamming_distance = recover_key_from_traces(
            traces,
            collected_traces_per_chosen_ciphertext,
            used_traces_per_chosen_ciphertext,
            interval_models,
        )
        row = build_result_row(
            key_index,
            trace_path,
            collected_traces_per_chosen_ciphertext,
            used_traces_per_chosen_ciphertext,
            recovered_pairs,
            recovered_messages,
            corrected_patterns,
            total_hamming_distance,
            max_hamming_distance,
            reference_key,
        )
        rows.append(row)

        print(
            f"secretkey{key_index}: "
            f"success={row['key_success']}, "
            f"pairs={row['coefficient_accuracy']:.2%}, "
            f"individual={row['individual_accuracy']:.2%}, "
            f"corrected={row['corrected_patterns']}, "
            f"avg_hamming={row['average_hamming_distance']:.3f}, "
            f"max_hamming={row['max_hamming_distance']}, "
            f"message_avg={row['message_average_bit_accuracy']:.2%}"
        )

    result_rows = list(rows)
    if result_rows:
        summary_row = {
            "secret_key_index": "all_average",
            "trace_file": "all_secretkeys",
            "collected_traces_per_chosen_ciphertext": collected_traces_per_chosen_ciphertext,
            "used_traces_per_chosen_ciphertext": used_traces_per_chosen_ciphertext,
            "key_success": sum(row["key_success"] for row in result_rows),
            "key_success_rate": sum(row["key_success"] for row in result_rows) / len(result_rows),
        }
        average_fields = [
            "coefficient_accuracy",
            "individual_accuracy",
            "message_average_bit_accuracy",
            "average_hamming_distance",
        ]
        for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
            average_fields.append(f"message{ct_index + 1}_bit_accuracy")
        sum_fields = [
            "correct_coefficients",
            "total_coefficients",
            "correct_individual_coefficients",
            "total_individual_coefficients",
            *[f"correct_poly{poly_index}" for poly_index in range(KYBER_K)],
            "corrected_patterns",
            "missing_reference_patterns",
        ]
        for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
            message_number = ct_index + 1
            sum_fields.extend([
                f"message{message_number}_correct_bits",
                f"message{message_number}_total_bits",
            ])
        for field in average_fields:
            summary_row[field] = sum(row[field] for row in result_rows) / len(result_rows)
        for field in sum_fields:
            summary_row[field] = sum(row[field] for row in result_rows)
        summary_row["max_hamming_distance"] = max(row["max_hamming_distance"] for row in result_rows)
        rows.append(summary_row)

        summary_message_accuracy_text = ", ".join(
            f"m{ct_index + 1}={summary_row[f'message{ct_index + 1}_bit_accuracy']:.2%}"
            for ct_index in range(CHOSEN_CIPHERTEXT_COUNT)
        )
        print(
            "all_average: "
            f"success={summary_row['key_success']}/{len(result_rows)} ({summary_row['key_success_rate']:.2%}), "
            f"messages: {summary_message_accuracy_text}, "
            f"message_avg={summary_row['message_average_bit_accuracy']:.2%}"
        )

    write_results(rows, output_csv)
    print("CSV saved to:", output_csv)


def parse_recovery_args():
    parser = argparse.ArgumentParser(description="Recover Kyber768 secret keys from chosen-ciphertext traces.")
    parser.add_argument(
        "--traces-per-ct",
        type=int,
        default=DEFAULT_USED_TRACES_PER_CHOSEN_CIPHERTEXT,
        help="Number of leading traces to use from each chosen ciphertext block.",
    )
    parser.add_argument(
        "--collected-traces-per-ct",
        type=int,
        default=DEFAULT_COLLECTED_TRACES_PER_CHOSEN_CIPHERTEXT,
        help="Number of traces actually collected for each chosen ciphertext block.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=OUTPUT_CSV,
        help="Output CSV path.",
    )
    parser.add_argument(
        "--peak-plot",
        type=Path,
        default=PEAK_PLOT,
        help="Output PNG path for m1-m0 and selected local maxima.",
    )
    return parser.parse_args()


SCHEME_NAME = "Kyber768"
FILE_SUFFIX = "kyber768"
SWEEP_OUTPUT_CSV = (
    Path(__file__).resolve().parent
    / "ExperimentResult"
    / "kyber768_longer_codewords_random_trace_count_sweep_result.csv"
)
SWEEP_PEAK_PLOT = (
    Path(__file__).resolve().parent
    / "Figures"
    / "kyber768_longer_codewords_trace_count_sweep_m1_minus_m0_local_maxima.png"
)

SELECTED_TRACE_COUNTS = [10, 20, 30, 40, 50, 60, 70, 80, 90]
TRIALS_PER_TRACE_COUNT = 200
POOL_TRACES_PER_MESSAGE = 100


def safe_plot_m1_minus_m0_with_peaks(d, interval_peaks, output_path):
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plot_len = min(PLOT_LEN, len(d))
    d_plot = d[:plot_len]
    visible_peaks = interval_peaks[interval_peaks < plot_len]

    plt.figure(figsize=(700, 7), dpi=50)
    plt.plot(np.arange(plot_len), d_plot, linewidth=0.8, label="m1 - m0")
    plt.scatter(
        visible_peaks,
        d_plot[visible_peaks],
        s=12,
        c="red",
        label=f"selected local maxima ({len(visible_peaks)})",
        zorder=3,
    )
    plt.xlabel("sample index")
    plt.ylabel("mean difference")
    plt.title(f"{SCHEME_NAME} longer-codeword profiling mean difference and selected local maxima")
    plt.legend(loc="best")
    plt.tight_layout()
    plt.savefig(output_path, dpi=50)
    plt.close()
    print("Peak plot saved to:", output_path, flush=True)


def recover_random_trial(traces, selected_trace_count, interval_models, rng):
    recovered_messages = []
    for ct_index in range(CHOSEN_CIPHERTEXT_COUNT):
        start = ct_index * POOL_TRACES_PER_MESSAGE
        end = start + POOL_TRACES_PER_MESSAGE
        traces_block = traces[start:end, :]
        selected_indices = rng.choice(POOL_TRACES_PER_MESSAGE, size=selected_trace_count, replace=False)
        selected_traces = traces_block[selected_indices, :]
        recovered_messages.append(recover_message_from_traces(selected_traces, interval_models))

    pattern_matrix = np.array(recovered_messages, dtype=np.int8).T
    recovered_pairs, distances = closest_secret_pairs(pattern_matrix)
    corrected_patterns = int(np.count_nonzero(distances))
    total_hamming_distance = int(np.sum(distances))
    max_hamming_distance = int(np.max(distances))

    return recovered_pairs, recovered_messages, corrected_patterns, total_hamming_distance, max_hamming_distance


def all_message_accuracies_are_one(message_accuracies):
    flat_accuracies = []
    for accuracy in message_accuracies:
        if isinstance(accuracy, list):
            flat_accuracies.extend(accuracy)
        else:
            flat_accuracies.append(accuracy)
    return all(accuracy == 1.0 for accuracy in flat_accuracies)


def trial_metrics(traces, reference_key, selected_trace_count, interval_models, rng):
    recovered_pairs, recovered_messages, corrected_patterns, total_hamming_distance, max_hamming_distance = recover_random_trial(
        traces,
        selected_trace_count,
        interval_models,
        rng,
    )
    key_metrics = compare_recovered_to_reference(recovered_pairs, reference_key)
    message_metrics = compare_recovered_messages_to_reference(recovered_messages, reference_key)

    return {
        "key_success": key_metrics["correct_coefficients"] == KYBER_N,
        "coefficient_accuracy": key_metrics["coefficient_accuracy"],
        "individual_accuracy": key_metrics["individual_accuracy"],
        "message_success": all_message_accuracies_are_one(message_metrics["message_accuracies"]),
        "message_bit_accuracy": message_metrics["message_average_accuracy"],
        "corrected_patterns": corrected_patterns,
        "average_hamming_distance": total_hamming_distance / KYBER_N,
        "max_hamming_distance": max_hamming_distance,
        "missing_reference_patterns": message_metrics["missing_reference_patterns"],
    }


def summarize_metrics(metrics_list):
    trials = len(metrics_list)
    key_successes = sum(int(metrics["key_success"]) for metrics in metrics_list)
    message_successes = sum(int(metrics["message_success"]) for metrics in metrics_list)
    return {
        "trials": trials,
        "key_successes": key_successes,
        "key_success_ratio": key_successes / trials,
        "coefficient_accuracy_mean": sum(metrics["coefficient_accuracy"] for metrics in metrics_list) / trials,
        "individual_accuracy_mean": sum(metrics["individual_accuracy"] for metrics in metrics_list) / trials,
        "message_successes": message_successes,
        "message_success_ratio": message_successes / trials,
        "message_bit_accuracy_mean": sum(metrics["message_bit_accuracy"] for metrics in metrics_list) / trials,
        "corrected_patterns_mean": sum(metrics["corrected_patterns"] for metrics in metrics_list) / trials,
        "average_hamming_distance_mean": sum(metrics["average_hamming_distance"] for metrics in metrics_list) / trials,
        "max_hamming_distance_max": max(metrics["max_hamming_distance"] for metrics in metrics_list),
        "missing_reference_patterns_mean": sum(metrics["missing_reference_patterns"] for metrics in metrics_list) / trials,
    }


def make_row(selected_trace_count, secret_key_index, summary):
    return {
        "selected_traces_per_message": selected_trace_count,
        "secret_key_index": secret_key_index,
        "trials": summary["trials"],
        "key_successes": summary["key_successes"],
        "key_success_ratio": summary["key_success_ratio"],
        "coefficient_accuracy_mean": summary["coefficient_accuracy_mean"],
        "individual_accuracy_mean": summary["individual_accuracy_mean"],
        "message_successes": summary["message_successes"],
        "message_success_ratio": summary["message_success_ratio"],
        "message_bit_accuracy_mean": summary["message_bit_accuracy_mean"],
        "corrected_patterns_mean": summary["corrected_patterns_mean"],
        "average_hamming_distance_mean": summary["average_hamming_distance_mean"],
        "max_hamming_distance_max": summary["max_hamming_distance_max"],
        "missing_reference_patterns_mean": summary["missing_reference_patterns_mean"],
    }


def print_table(rows):
    headers = ["traces", "key", "key_success", "coeff", "msg_success", "msg_bits"]
    print("\n" + " | ".join(headers))
    print(" | ".join("-" * len(header) for header in headers))
    for row in rows:
        print(
            f"{row['selected_traces_per_message']} | "
            f"{row['secret_key_index']} | "
            f"{row['key_success_ratio']:.4%} | "
            f"{row['coefficient_accuracy_mean']:.4%} | "
            f"{row['message_success_ratio']:.4%} | "
            f"{row['message_bit_accuracy_mean']:.4%}"
        )


def run_sweep(dataset_dir, output_csv, peak_plot, selected_trace_counts, trials, seed):
    rng = np.random.default_rng(seed)
    print(f"Building {SCHEME_NAME} longer-codeword templates...", flush=True)
    profiling_0 = load_traces(dataset_dir / f"profiling0_{FILE_SUFFIX}.npy")
    profiling_1 = load_traces(dataset_dir / f"profiling1_{FILE_SUFFIX}.npy")
    interval_models = prepare_lda_templates(
        profiling_0, profiling_1, peak_plot, safe_plot_m1_minus_m0_with_peaks
    )
    print(f"Templates ready. Seed={seed}. Starting sweep.", flush=True)

    key_data = []
    for key_index in range(1, KEY_COUNT + 1):
        trace_path = dataset_dir / f"secretkey{key_index}_{FILE_SUFFIX}.npy"
        if not trace_path.exists():
            print(f"secretkey{key_index}: missing; skipped.", flush=True)
            continue
        traces = load_traces(trace_path)
        expected_traces = CHOSEN_CIPHERTEXT_COUNT * POOL_TRACES_PER_MESSAGE
        if traces.shape[0] < expected_traces:
            print(f"secretkey{key_index}: only {traces.shape[0]} traces, need {expected_traces}; skipped.", flush=True)
            continue
        key_data.append((key_index, traces, load_reference_key(key_index)))

    rows = []
    display_rows = []
    metrics_by_trace_count = {trace_count: [] for trace_count in selected_trace_counts}

    for key_index, traces, reference_key in key_data:
        print(f"\nsecretkey{key_index}", flush=True)
        for selected_trace_count in selected_trace_counts:
            if selected_trace_count > POOL_TRACES_PER_MESSAGE:
                raise ValueError(f"selected_trace_count={selected_trace_count} exceeds {POOL_TRACES_PER_MESSAGE}.")

            key_metrics_for_trace_count = []
            for _ in range(trials):
                metrics = trial_metrics(
                    traces,
                    reference_key,
                    selected_trace_count,
                    interval_models,
                    rng,
                )
                key_metrics_for_trace_count.append(metrics)
                metrics_by_trace_count[selected_trace_count].append(metrics)

            summary = summarize_metrics(key_metrics_for_trace_count)
            row = make_row(selected_trace_count, key_index, summary)
            rows.append(row)
            display_rows.append(row)
            print(
                f"  traces={selected_trace_count}: "
                f"key={row['key_success_ratio']:.4%}, "
                f"coeff={row['coefficient_accuracy_mean']:.4%}, "
                f"msg={row['message_success_ratio']:.4%}, "
                f"msg_bits={row['message_bit_accuracy_mean']:.4%}",
                flush=True,
            )

    for selected_trace_count in selected_trace_counts:
        all_metrics_for_count = metrics_by_trace_count[selected_trace_count]
        if all_metrics_for_count:
            overall_summary = summarize_metrics(all_metrics_for_count)
            row = make_row(selected_trace_count, "overall_average_all_keys", overall_summary)
            rows.append(row)
            display_rows.append(row)

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(rows[0].keys()) if rows else []
    with output_csv.open("w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print_table(display_rows)
    print("\nCSV saved to:", output_csv, flush=True)


def parse_trace_counts(value):
    return [int(item.strip()) for item in value.split(",") if item.strip()]


def parse_args():
    parser = argparse.ArgumentParser(description=f"{SCHEME_NAME} longer-codeword recovery probability sweep with random trace counts.")
    parser.add_argument("--dataset", type=Path, default=DATASET_DIR)
    parser.add_argument("--output-csv", type=Path, default=SWEEP_OUTPUT_CSV)
    parser.add_argument("--peak-plot", type=Path, default=SWEEP_PEAK_PLOT)
    parser.add_argument("--trace-counts", type=parse_trace_counts, default=SELECTED_TRACE_COUNTS)
    parser.add_argument("--trials", type=int, default=TRIALS_PER_TRACE_COUNT)
    parser.add_argument("--seed", type=int, default=20260521)
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_sweep(
        args.dataset,
        args.output_csv,
        args.peak_plot,
        args.trace_counts,
        args.trials,
        args.seed,
    )
