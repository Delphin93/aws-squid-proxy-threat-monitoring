
# AWS Squid Proxy – Automated Web Access Monitoring and Threat Response System

## 1. Project Overview

This project presents an automated web access monitoring and threat response system implemented using Squid Proxy on Amazon Web Services (AWS).

The system monitors web access activity through Squid Proxy access logs. A Python-based log analyzer identifies repeated denied requests and classifies suspicious activity based on the number of denied requests within a five-minute monitoring window.

Medium-risk activity is recorded for monitoring, while high-risk activity triggers an automated notification workflow using Amazon EventBridge, AWS Lambda, and Amazon Simple Notification Service (SNS).

## 2. Project Architecture

![AWS Squid Proxy Architecture](architecture/Architecture.jpg)

The architecture consists of a client EC2 instance, a Squid Proxy server, a Python log analyzer, Amazon EventBridge, AWS Lambda, and Amazon SNS.

## 3. Project Objectives

- Deploy and configure Squid Proxy on an AWS EC2 instance.
- Monitor web access activity using Squid access logs.
- Develop a Python-based log analyzer to identify repeated denied requests.
- Classify suspicious activity into different risk levels.
- Automate high-risk security notifications using AWS services.
- Improve visibility into web access activity and support cloud security monitoring.

## 4. Technologies Used

- Amazon EC2
- Ubuntu Server
- Squid Proxy
- Python 3
- Amazon EventBridge
- AWS Lambda
- Amazon SNS
- Linux
- Git and GitHub

## 5. Project Workflow

1. A client sends a web request through the Squid Proxy server.
2. Squid evaluates the request and allows or denies access according to its configured access-control rules.
3. Squid records request activity in its access log.
4. The Python log analyzer examines denied requests within a five-minute monitoring window.
5. The analyzer assigns a risk level based on the number of denied requests.
6. High-risk events are published to Amazon EventBridge.
7. AWS Lambda receives and processes the security event.
8. Amazon SNS sends an email notification when the event is classified as High Risk.

## 6. Risk Classification

The system uses the following thresholds:

| Denied Requests | Risk Level | Risk Score | Response |
|---|---|---|---|
| 1–2 | Medium | 30 | Monitoring |
| 3 or more | High | 80 | Email notification |

The risk classification is based on denied requests detected within the configured five-minute monitoring window.

## 7. Python Scripts

The `scripts` folder contains the Python implementation:

- **log_analyzer.py:** Reads Squid access logs, identifies denied requests, classifies risk levels, records incident information, and publishes high-risk events to EventBridge.
- **lambda_function.py:** Processes EventBridge events and publishes high-risk security notifications through Amazon SNS.

The Lambda function reads the SNS topic ARN from an environment variable named `SNS_TOPIC_ARN`, rather than storing the account-specific ARN directly in the source code.

## 8. Testing and Validation

The following scenarios were tested during project implementation:

- A single denied request was classified as Medium Risk with a score of 30.
- Three denied requests were classified as High Risk with a score of 80.
- A high-risk event triggered the EventBridge and Lambda notification workflow.
- An SNS email notification was successfully received during testing.
- Python syntax checks were performed on the updated source files.

## 9. Project Limitations

- The current response mechanism sends notifications; it does not automatically block client IP addresses.
- Medium-risk activity is monitored without sending an email alert.
- The AWS EC2 instances used for implementation have been terminated after testing. The project is therefore not currently running as a live service.

## 10. Future Enhancements

- Implement access restrictions for approved websites and selected users.
- Introduce automated client blocking for confirmed threats.
- Develop a security monitoring dashboard.
- Extend threat detection with additional behavioral analysis.
- Improve incident reporting and historical analysis.

## 11. Repository Structure

```text
aws-squid-proxy-threat-monitoring/
│
├── architecture/
│   └── Architecture.jpg
│
├── scripts/
│   ├── log_analyzer.py
│   ├── lambda_function.py
│   └── README.md
│
└── README.md
```

## 12. Conclusion

This project demonstrates how Squid Proxy logs and AWS services can be integrated to monitor web access activity, identify repeated denied requests, classify suspicious behavior, and automate security notifications.

It provides practical exposure to cloud infrastructure, Python automation, proxy monitoring, and AWS event-driven security services.
