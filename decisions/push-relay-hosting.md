- C-push-relay-hosting [app] Exclude the push relay's request logs and keep its URL stable when the front end changes — the relay needs only outcome counts and gate processes need one stable URL.

If the relay runs on Cloud Run behind an external Application Load
Balancer, follow the
[ingress and address header setup](../push-relay/README.md#cloud-run-behind-an-external-application-load-balancer)
before trusting the load balancer's address header.
