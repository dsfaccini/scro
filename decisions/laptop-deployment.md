- C-laptop-deployment [deploy] Support laptop deployment after launch on the person's own machine. Release each OS only with verified whole-agent confinement. Ship Linux first if its profile passes and macOS remains unverified. — Save a separate VM while keeping agents away from the vault and the person's approval session.

[Laptop deployment](../docs/design/laptop-mode.md) section 3.1 sets the
requirements each profile must pass. Implementation is pending. The choice
of confinement mechanism for each OS, the browser setup, the product
wording and the same-address notice remain open.
