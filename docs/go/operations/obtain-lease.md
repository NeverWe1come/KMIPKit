# Obtain Lease (Go)

<!-- generated: about -->

Part of the [Go guide](../../go.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.ObtainLease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

Asks for how long a copy of a key may be used.

```go
func leaseOf(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	lease, err := client.ObtainLease(ctx, &kmipkit.ObtainLeaseRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	if lease.LeaseTime == 0 {
		fmt.Println("no limit")
	} else {
		fmt.Println("use it for", time.Duration(lease.LeaseTime)*time.Second)
	}
	fmt.Println("last changed:", time.Unix(lease.LastChangeDate, 0))
	return nil
}
```

## Advanced example

A copy of a key in memory. While the lease lasts, no request is sent. When
it ends, the program asks for another, and reads the key again only if it
changed.

```go
// cachedKey is for one goroutine at a time.
type cachedKey struct {
	id      kmipkit.ID
	bytes   kmipkit.Secret
	changed int64     // Last Change Date of the copy
	until   time.Time // end of the lease
}

func (c *cachedKey) use(ctx context.Context, client *kmipkit.Client) (kmipkit.Secret, error) {
	if c.bytes != nil && time.Now().Before(c.until) {
		return c.bytes, nil
	}
	asked := time.Now() // before asking: the lease may run from then
	lease, err := client.ObtainLease(ctx, &kmipkit.ObtainLeaseRequest{UniqueIdentifier: c.id})
	if err != nil {
		return nil, err // without a lease, the copy is not used
	}
	if c.bytes == nil || lease.LastChangeDate != c.changed {
		got, err := client.Get(ctx, kmipkit.NewGetRequest(c.id))
		if err != nil {
			return nil, err
		}
		defer got.Wipe()
		fresh, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
		if err != nil {
			return nil, err
		}
		c.bytes.Wipe()
		c.bytes, c.changed = fresh, lease.LastChangeDate
	}
	c.until = asked.Add(time.Duration(lease.LeaseTime) * time.Second)
	if lease.LeaseTime == 0 { // no limit: still look for changes now and then
		c.until = asked.Add(time.Hour)
	}
	if !time.Now().Before(c.until) {
		return nil, errors.New("the lease ended before the key arrived")
	}
	return c.bytes, nil
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `UniqueIdentifier` | `ID` | *Unique Identifier* of the object. |
| `LeaseTime` | `uint32` | *Lease Time*: how long the client may use the object, in seconds. |
| `LastChangeDate` | `int64` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
