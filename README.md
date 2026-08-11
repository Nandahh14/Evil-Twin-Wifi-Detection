## Behaviour-Aware Evil Twin Wi-Fi Detection System

This repository contains the source code for the **Behaviour-Aware Evil Twin Wi-Fi Detection System**, developed as part of an MSc Cyber Security project at Munster Technological University (MTU).

## Overview

The project provides a behaviour-based approach for detecting **Evil Twin attacks and Rogue Access Points (RAPs)** in Wi-Fi networks.

Instead of relying only on network identifiers such as SSID and BSSID, the system examines different behavioural characteristics of a wireless network. The results from these checks are combined to calculate an overall risk score and identify potentially suspicious networks.

## Behavioural Features

The detection system analyses eight main features:

1. BSSID Stability
2. RSSI Entropy and Variance
3. DHCP Response Timing
4. DNS Resolution Consistency
5. TLS Certificate Validation
6. Gateway OS Fingerprinting
7. Adaptive Baseline Learning
8. Multi-AP SSID Correlation

Each feature contributes to the overall behavioural risk assessment of the detected network.

## System Architecture

The application consists of two main components:

### Backend

The backend is developed using **Python and Flask**. It is responsible for:

* Wi-Fi network scanning
* Network information collection
* Behavioural feature analysis
* Risk-score calculation
* Adaptive baseline processing
* Multi-AP analysis
* REST API communication

### Frontend

The frontend is developed using **Angular** and provides a dashboard for:

* Viewing detected Wi-Fi networks
* Displaying network information
* Viewing behavioural analysis results
* Displaying calculated risk levels
* Providing security information to the user

## Risk Assessment

The system combines the behavioural indicators using a weighted risk-scoring model.

Each feature produces an individual anomaly value, and these values contribute to the final risk score. Based on the calculated score, the system determines the level of risk associated with the analysed wireless network.

This approach allows multiple network behaviours to be considered together rather than making a decision based on a single indicator.

## Repository Structure

```text
Evil-Twin-Wifi-Detection/
│
└── WIFI DASHBOARD/
    ├── backend/     # Flask backend and behavioural analysis
    └── frontend/    # Angular dashboard
```

## Technologies Used

* Python
* Flask
* Angular
* TypeScript
* HTML
* CSS
* REST API
* Wireless Network Analysis

## Key Features

* Behaviour-based Wi-Fi threat detection
* Evil Twin and Rogue Access Point identification
* Weighted behavioural risk assessment
* Adaptive learning of trusted network behaviour
* Multi-AP SSID correlation
* Real-time network analysis
* Interactive web dashboard
* Modular frontend and backend architecture

## Purpose

The purpose of this project is to investigate how multiple behavioural characteristics of Wi-Fi networks can be used together to improve the identification of suspicious or impersonated wireless access points.

The implementation accompanies the MSc Cyber Security project report and demonstrates the proposed detection and risk-analysis framework.

## Author

**Nanda Suresh**
MSc Cyber Security
Munster Technological University (MTU)
Cork, Ireland

## Disclaimer

This project was developed for academic research and defensive cybersecurity purposes. It should only be used in environments where appropriate permission has been obtained.
