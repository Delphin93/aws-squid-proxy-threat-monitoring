
# Python Scripts – Squid Proxy Threat Monitoring

This folder contains the Python scripts used to implement automated web access monitoring and threat detection in the AWS Squid Proxy project.

## 1. log_analyzer.py

This script analyzes the Squid Proxy access log to identify denied web access requests.

**Key functions:**
- Reads Squid access log entries.
- Counts denied requests from the configured client IP.
- Monitors activity within a five-minute time window.
- Classifies suspicious activity based on the number of denied requests.
- Assigns risk levels and scores:
  - Medium Risk: 1–2 denied requests (Score: 30)
  - High Risk: 3 or more denied requests (Score: 80)
- Stores incident information in a CSV file.
- Publishes high-risk security events to Amazon EventBridge.

## 2. lambda_function.py

This AWS Lambda function processes security events received from Amazon EventBridge.

**Key functions:**
- Extracts client IP, blocked request count, risk score, and risk level.
- Checks whether the event is classified as High Risk.
- Publishes an email alert through Amazon SNS for high-risk events.
- Logs event information for monitoring.

## 3. Project Workflow

1. The client sends web requests through the Squid Proxy.
2. Squid records the requests in its access log.
3. The Python log analyzer examines denied requests.
4. The analyzer classifies the activity based on risk thresholds.
5. High-risk events are published to Amazon EventBridge.
6. AWS Lambda processes the event.
7. Amazon SNS sends an email notification.

## 4. Technologies Used

- Python 3
- Squid Proxy
- Amazon EC2
- Amazon EventBridge
- AWS Lambda
- Amazon SNS
- Linux (Ubuntu)

