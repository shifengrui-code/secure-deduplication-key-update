# Secure Deduplication System with Key Update

This project is a web-based prototype system for encrypted data deduplication with key update support. It was developed as part of my undergraduate research on secure cloud storage and encrypted deduplication.

## Overview

The system is implemented using Flask and provides basic functions such as user registration, login, file upload, encrypted storage, deduplication checking, file download, and key update.

The system consists of four main components:

* Client
* Key Server
* Cloud Service Provider
* Position Oracle

It explores a mechanism that combines OPRF-based key generation, CAONT-based data transformation, and position-hint-based recovery control to support cloud-side re-encryption while reducing client-side update cost.

## Features

* User registration and login
* File upload and encrypted storage
* Encrypted deduplication
* Key update support
* Position hint based recovery control
* Experimental evaluation scripts

## Tech Stack

* Python
* Flask
* SQLite
* Cryptography
* HTML / CSS

## Project Structure

```text
secure-deduplication-key-update/
├── app.py
├── modules/
├── templates/
├── static/
├── experiments/
└── docs/
```

## How to Run

```bash
pip install -r requirements.txt
python app.py
```

Then open:

```text
http://127.0.0.1:5000
```

## Notes

This is a research prototype for educational and demonstration purposes. Sensitive keys, database files, and test data are not included.
