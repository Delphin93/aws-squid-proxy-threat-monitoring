
import json
import os
import boto3

sns = boto3.client("sns", region_name="us-east-1")

# Read the SNS topic ARN from an environment variable.
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def lambda_handler(event, context):
    detail = event.get("detail", {})

    client_ip = detail.get("client_ip", "Unknown")
    blocked_count = detail.get("blocked_count", 0)
    risk_score = detail.get("risk_score", 0)
    risk_level = detail.get("risk_level", "Unknown")

    print("Squid Proxy Security Alert")
    print("Client IP:", client_ip)
    print("Blocked requests:", blocked_count)
    print("Risk score:", risk_score)
    print("Risk level:", risk_level)

    if risk_level == "High":
        subject = "HIGH RISK: Squid Proxy Security Alert"

        message = (
            "A high-risk event was detected by the Squid Proxy system.\n\n"
            f"Client IP: {client_ip}\n"
            f"Blocked requests: {blocked_count}\n"
            f"Risk score: {risk_score}\n"
            f"Risk level: {risk_level}\n"
            "Action: Investigate the client and review proxy logs."
        )

        response = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject,
            Message=message
        )

        print("SNS email alert submitted. Message ID:", response["MessageId"])
        response_message = "High-risk alert submitted to SNS."

    else:
        print("No email sent: risk level is not High.")
        response_message = "Security event recorded for monitoring."

    return {
        "statusCode": 200,
        "body": json.dumps({
            "client_ip": client_ip,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "response": response_message
        })
    }
