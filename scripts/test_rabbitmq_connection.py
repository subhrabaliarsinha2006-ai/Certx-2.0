
import os
from pathlib import Path

import pika
from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parents[1]
load_dotenv(PROJECT_ROOT / ".env")

username = os.getenv("RABBITMQ_DEFAULT_USER")
password = os.getenv("RABBITMQ_DEFAULT_PASS")

if not username or not password:
    raise RuntimeError("RabbitMQ credentials are missing from .env")

connection = None

try:
    credentials = pika.PlainCredentials(username, password)

    parameters = pika.ConnectionParameters(
        host="127.0.0.1",
        port=5672,
        credentials=credentials,
        heartbeat=60,
        blocked_connection_timeout=30,
        connection_attempts=3,
        retry_delay=2
    )

    connection = pika.BlockingConnection(parameters)
    channel = connection.channel()

    queue_name = "certx.healthcheck"

    channel.queue_declare(
        queue=queue_name,
        durable=True
    )

    message = b"CertX RabbitMQ connectivity test"

    channel.basic_publish(
        exchange="",
        routing_key=queue_name,
        body=message,
        properties=pika.BasicProperties(delivery_mode=2),
        mandatory=True
    )

    method, properties, received_message = channel.basic_get(
        queue=queue_name,
        auto_ack=False
    )

    if method is None or received_message != message:
        raise RuntimeError("RabbitMQ message verification failed")

    channel.basic_ack(delivery_tag=method.delivery_tag)

    print("RABBITMQ CONNECTION: SUCCESS")
    print("PYTHON CLIENT: PIKA")
    print("MESSAGE PUBLISH: SUCCESS")
    print("MESSAGE CONSUMPTION: SUCCESS")
    print("QUEUE:", queue_name)

except pika.exceptions.AMQPError as error:
    print("RABBITMQ CONNECTION FAILED:", error)
    raise

finally:
    if connection is not None and connection.is_open:
        connection.close()
        print("RABBITMQ CONNECTION CLOSED")
