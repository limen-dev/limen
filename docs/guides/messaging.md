# RabbitMQ and Kafka

Limen gives your RabbitMQ or Kafka client a local address that needs no password. Every operation is checked against your role and audited. Message contents never are.

> **Unverified:** not tested with Amazon MQ, MSK, Event Hubs or Google Managed Kafka.

## Connect to RabbitMQ

```sh
limen mq connect events-rabbit-staging
# Run: amqp://limen:limen@127.0.0.1:51234/%2F
```

Point any AMQP 0-9-1 client at that URL. The user name and password in it are ignored. `--user` picks the broker user and `--vhost` the virtual host.

## Connect to Kafka

```sh
limen kafka connect events-kafka-staging --brokers 4
kcat -b 127.0.0.1:51234 -L
```

Use the address as your bootstrap server, with `security.protocol=PLAINTEXT`. `--brokers` must be at least the number of brokers in the cluster (default 8, at most 64). A client that connects and then hangs usually means it is too low.

## Add a broker

```yaml
kind: resource
version: v1
metadata: { name: events-kafka-staging, labels: { env: staging } }
spec:
  kafka:
    endpoint: "kafka-1.internal:9092"
    sasl: scram-sha-512                # none | plain | scram-sha-256 | scram-sha-512 | aws-msk-iam
    # hosts: ["*.kafka.example.com"]   # brokers outside the endpoint's domain
  worker_selector: { pool: staging }
```

Give the worker the CA and the logins:

```sh
limen-worker ... --broker-ca-file /etc/limen/broker-ca.pem \
                 --broker-credentials-file /etc/limen/broker-credentials.json
```

```json
{ "events-rabbit-staging": { "consumer": "password" },
  "events-kafka-staging":  { "consumer": "password" } }
```

For mutual TLS, give a login as `{ "password": "…", "client_cert_file": "/c.pem", "client_key_file": "/k.pem" }`. TLS is on by default; `tls: false` is for local brokers.

The worker takes its login to every Kafka broker the cluster names, so it only follows brokers in the endpoint's own domain. List `hosts` for any others, and when many customers share the domain, such as `amazonaws.com`. For managed Kafka, see [AWS](cloud-aws.md#kafka), [Google Cloud](cloud-google.md#kafka) and [Azure](cloud-azure.md#kafka).

## Limit what a role can do

```yaml
- resources: { kind: [rabbitmq], labels: { env: [staging] } }
  mq:
    users: [consumer]
    vhosts: ["/"]                  # default: only "/"
    classes: [read]                # read | write | configure; default read and write
    names: ["orders.*"]            # exchanges and queues; default any
- resources: { kind: [kafka], labels: { env: [staging] } }
  kafka:
    users: [consumer]
    classes: [read]                # read | write | admin; default read
    topics: ["orders.*"]           # default: any that isn't internal
    groups: ["dev-*"]              # consumer groups; default any
```

A refused RabbitMQ operation closes that channel with `403 ACCESS_REFUSED`. Kafka clients get the usual `TOPIC_AUTHORIZATION_FAILED`, and don't see topics they can't reach.

## What is audited

- **RabbitMQ:** each publish, consume, declare and bind, with the names and the **size** of the message. Deliveries and acknowledgements are counted, not listed.
- **Kafka:** group, offset and admin requests, one by one. Produce and fetch are logged at first contact with a topic, then once a minute with totals.
- **Never recorded:** message bodies, keys, values and headers.

## Limits

- **RabbitMQ:** no AMQP 1.0, Streams, MQTT or STOMP. Open the management UI as a [web app](web-apps.md).
- **Kafka:** no transactions, ACL changes, config changes or partition reassignment.
- A Kafka client opens a session per broker, so count three or four per consumer against the worker's `--max-sessions`.
- Every RabbitMQ publish is an audit event. Keep producers that send thousands of messages a second off Limen, or size the audit store for them.
