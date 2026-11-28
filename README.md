# AWS Squid Proxy – Automated Web Access Monitoring and Threat Response System

## Project Overview

This project presents an automated web access monitoring and threat response system implemented using Squid Proxy on Amazon Web Services (AWS).

The system monitors web access activity through Squid proxy access logs and uses a Python-based log analyzer to identify repeated blocked requests. Detected activities are classified into risk levels based on the number of denied requests within a five-minute monitoring window.

Medium-risk activity is monitored, while high-risk activity triggers an automated notification workflow using Amazon EventBridge, AWS Lambda, and Amazon Simple Notification Service (SNS).


## Project Architecture

![AWS Squid Proxy Architecture](architecture/Architecture.jpg)


## Project Objectives

- Deploy and configure Squid Proxy on an AWS EC2 instance.
- Monitor web access activity using Squid access logs.
- Develop a Python-based log analyzer to identify repeated denied requests.
- Classify suspicious activity into different risk levels.
- Automate high-risk notifications using AWS services.
- Improve visibility into web access activity and support cloud security monitoring.

## Technologies Used

- Amazon EC2
- Ubuntu Server
- Squid Proxy
- Python
- Amazon EventBridge
- AWS Lambda
- Amazon SNS
- AWS Cloud Infrastructure

## Project Workflow

1. A client sends a web request through the Squid Proxy server.
2. Squid evaluates the request and allows or denies access according to its configured access-control rules.
3. Squid records request activity in its access log.
4. The Python log analyzer examines denied requests within a five-minute window.
5. The analyzer assigns a risk level based on the number of denied requests.
6. High-risk events are forwarded through Amazon EventBridge to AWS Lambda.
7. Lambda
