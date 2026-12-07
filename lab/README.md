# BGP simulation lab

The router under test runs the BIRD config bgp_auto renders. Each of its neighbors is faked in
its own network namespace, so nothing touches NetBox, real routers or the internet.

Needs root on Linux with `iproute2`, `bird` and `python3-jinja2`.

    # leak and import-filter test (nl-ix1, nl-transit, vultr-ix1, vultr-transit)
    sudo python3 lab/lab.py policy --node vultr-ix1

    # route-size test, using bgp_loadgen from bgpfc
    (cd ../bgpfc && cargo build --release -p bgpfc-bench)
    sudo python3 lab/lab.py load --node vultr-ix1 \
        --loadgen ../bgpfc/target/release/bgp_loadgen \
        --prefixes 50,1000,100000,500000 --scenario flap --csv results.csv

Exit status is non-zero on any failure.

## Reading load results

* A session that is `Down` with result `ok` was sent more than its `max_prefix`: the limit worked.
* `filtered` on an IRR-filtered session is expected, because synthetic prefixes are random.
* `settle_s` is only accurate to about a second. With `churn` it includes the churn period.

## Not simulated

* The input is the test fixture, with peer ASNs and own prefixes remapped (the originals are
  documentation values that our filters reject). Other `--fixture` files get the same changes.
* TCP MD5 passwords, multihop eBGP, BFD, OSPF, GRE tunnels and RPKI (no RTR cache, so every route
  is "unknown").
* IPv6 is skipped, with a notice, on hosts where it is turned off. `load` is IPv4 only.
* `policy` does not cover communities, local preference, prepends or `max_prefix`.
