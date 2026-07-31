import json
import requests
import lzma
import sqlite3
import os
import time
import tarfile
import sqlite3

import bs4
from bs4 import BeautifulSoup


# create a python dictionary 
d = {"name": "Geeks", "topic": "dict", "task": "iterate"}

# default looping gives keys
for keys in d:
	print(keys)
    