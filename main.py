#!/usr/bin/env python3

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



"""
Purpose: to aggregate CVS Entries, use Llama3 to analyze vulnerabilities, provide suggestions, deploy a custom RSS feed, compile and query threat database locally

Title: ThreatHub


Setup:
Ask questions about type of system
- OS Type
- Network Infrastructure
- Network Topology
- Exposed services (run nmap)

Workflow

Ask specific security questions
Call Llamma3 API to analyze, store information in local SQL database

Hit NVD API for recent CVE entries
Hit CISA KEV JSON feed
Hit Abuse.ch threat feeds
Hit vendor advisories
Hit OSV.dev
eliminate redundant API queries
Call Llamma3 API to analyze each entry
Deploy into custom feed

Create AI security briefing
With user input, view security briefing
With user input, summarize / explain threat model
With user input, query threat database

"""


#Setup

"""
Checks if user.json is empty. 
If empty, prompts user for a name. 
writes name to json and prints Hello, {name}
If name exists in user.json,
opens user.json and prints Hello, {name}
"""
def setup():
    print("Welcome to threathub!")
    time.sleep(.5)


    with open("user.json", "r") as f:
        content = f.read()

    if not content:
        print("Please enter a display name")
        name=input()
        with open("user.json", "w") as f:
            json.dump({"name": name}, f)
        print("Hello,", name)
    else:
        data = json.loads(content) 
        print("Hello,", data["name"])
        

def fetch_html(url):
    response = requests.get(url)
    #pulls html from url
    
    statusCode = response.status_code
    #status code of request 

    doc = BeautifulSoup(response.text, "html.parser")
    #new beautifulSoup object
    
    html = doc.prettify()
    #html text

    tag = doc.title

    urlComponents = {
            "response" : response, "statusCode" : statusCode, 
            "html" : html, "tag" : tag.string
            }

    return urlComponents


 
def fetch_json(api):
    response = requests.get(api, timeout=500)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.text[:300]}")
    data = response.json()

    return data


def saveToTxt(url,txtFileName, API):
    if API == False:
        html = (fetch_html(nist_url))    
        f = open(txtFileName, "w+")
        f.write(html["html"])
        f.seek(0)
        #print(f.read())
        f.close()


    else: 
        data = fetch_json(url)
        f = open(txtFileName, "w+")
        json_txt = json.dumps(data, indent = 2)
        f.write(json_txt)
        f.close()

   
#Sqlite3 database
sql_statements = [
    '''CREATE TABLE IF NOT EXISTS NIST(
        ID TEXT PRIMARY KEY,
        SourceID TEXT,
        published TEXT,
        lastModified TEXT,
        vulnStatus TEXT,
        cveTags TEXT,
        descriptions TEXT,
        affected TEXT,
        metrics TEXT,

        baseScore TEXT,
        baseSeverity TEXT,
        attackVector TEXT,
        privilegesRequired TEXT,
        exploitabilityScore TEXT,
        impactScore TEXT,


        weaknesses TEXT,
        refs TEXT
        )
    
     '''
     ]

database = "db1.db"

def createDB(database, sql_statements):
    try:
        with sqlite3.connect(f"sqlite3_DBs/{database}") as conn:
            print(f"Opened SQLite database with version {sqlite3.sqlite_version} successfully"
                  )

            #create a cursor
            cursor = conn.cursor()

            #execute statements
            for statement in sql_statements:
                cursor.execute(statement)

            #open CVE3.txt 
            with open("CVE3.txt") as f: 
                data = json.load(f)

            #iterate through each CVE, store each ID and date published in a dictionary
            CVES = []
            for item in data["vulnerabilities"]:
                cve = item["cve"]
                CVES.append({
                    "id": cve["id"],
                    "source_ID": cve["sourceIdentifier"],
                    "published": cve["published"],
                    "lastModified": cve["lastModified"],
                    "vulnStatus": cve["vulnStatus"],
                    "cveTags": cve["cveTags"],
                    "descriptions": cve["descriptions"],
                    "affected": cve.get("affected",[]),
                    "metrics": cve["metrics"],

                    "baseScore": cve["metrics"]["cvssMetricV31"][1]["cvssData"]["baseScore"],
                    "baseSeverity": cve["metrics"]["cvssMetricV31"][1]["cvssData"]["baseSeverity"],
                    "attackVector": cve["metrics"]["cvssMetricV31"][1]["cvssData"]["attackVector"],
                    "privilegesRequired": cve["metrics"]["cvssMetricV31"][1]["cvssData"]["privilegesRequired"],
                    "exploitabilityScore": cve["metrics"]["cvssMetricV31"][1]["exploitabilityScore"],
                    "impactScore": cve["metrics"]["cvssMetricV31"][1]["impactScore"],



                    "weaknesses": cve.get("weaknesses",[]),
                    "references": cve["references"]
                })


            #insert data into db file
            for cve in CVES:
                cursor.execute("""
                    INSERT OR IGNORE INTO NIST 
                    (ID, SourceID, Published, lastModified, vulnStatus, cveTags, Descriptions,
                            affected, metrics, baseScore, baseSeverity, attackVector, privilegesRequired,
                            exploitabilityScore, impactScore, weaknesses, refs)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                    cve["id"],
                    cve["source_ID"],
                    cve["published"],
                    cve["lastModified"],
                    cve["vulnStatus"],
                    json.dumps(cve["cveTags"]),
                    json.dumps(cve["descriptions"]),
                    json.dumps(cve["affected"]),
                    json.dumps(cve["metrics"]),

                    cve["baseScore"],
                    cve["baseSeverity"],
                    cve["attackVector"],
                    cve["privilegesRequired"],
                    cve["exploitabilityScore"],
                    cve["impactScore"],

                    json.dumps(cve["weaknesses"]),
                    json.dumps(cve["references"])
                    ))
                print(f"inserted entry into SQLite3 DB for ID: {cve["id"]}")
                
        
            #commit the changes
            conn.commit()
            print("Tables Created Successfully")
            pass

    except sqlite3.OperationalError as e:
        print("Failed to open database:", e)


#main loop

setup()
nist_url = "https://nvd.nist.gov/vuln/search#/nvd/home?sortOrder=3&sortDirection=2&offset=0&rowCount=200&resultType=records"
api_noParameters = "https://services.nvd.nist.gov/rest/json/cves/2.0"
api = "https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=2026-06-19T00:00:00.000&pubEndDate=2026-06-22T23:59:59.999"
saveToTxt(nist_url, "CVE2.txt", False)
saveToTxt(api, "CVE3.txt", True)
createDB(database, sql_statements)
