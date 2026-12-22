# Add a worker or proxy

A worker or proxy joins Limen with a token that works once. After that, it renews its own certificate.

1. **Create a token** as an admin. It lasts 15 minutes unless you say otherwise.
   ```sh
   limen admin token create --kind worker --label pool=payments-vpc --ttl 30m
   ```
   The labels decide [which resources](../policy.md#resource) the worker can serve.
2. **Start the worker.** It only connects out, to the proxy on 443.
   ```sh
   limen-worker --proxy-addr limen.example.com:443 --proxy-name limen.example.com \
     --join-token "$TOKEN" --data-dir /var/lib/limen/worker
   ```
   If the proxy uses Limen's own CA, add `--ca-file internal-ca.pem`.
3. **Check it.**
   ```sh
   limen admin components      # the worker, with 2 tunnels
   ```

Keep `--data-dir`: it holds the worker's key, and a restart needs it. For a proxy, use `--kind proxy`, and `--dns-name` for its public name.

## When it doesn't join

| Message | What to do |
|---|---|
| `invalid, expired, or already used join token` | Create a new token, with the right `--kind` |
| `DNS name … is not allowed by this join token` | Create the token with `--dns-name`, or add the name to `--proxy-dns-name` on the control plane |
| `certificate in … expired at …` | It was offline for longer than its certificate lasts (24 hours). Delete `--data-dir` and enroll again |
| `tunnel failed; reconnecting`, repeating | Check that it can reach the proxy on 443, and look for `rejected tunnel` in the proxy's log |
| `enrollment failed; retrying … Unavailable` | Wait. The control plane or proxy is still starting |

## Tokens that work more than once

`--static-join-token kind:token` on the control plane sets a reusable token, for autoscaled groups and development. **Anyone who has it can add a worker or proxy**, so keep it in a secret store and rotate it.
