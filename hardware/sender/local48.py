from plan import need
def integer(*v): return all(type(i) is int and 0<=i<2**63 for i in v)
def local_service(edge,scale,source,t,received,admit,tx,rx_by):
    """Given independently matched frame content. TX units only, no RX PHC argument."""
    need(integer(edge,scale,source,t,received,admit,tx,rx_by) and scale in (10**6,10**8)
         and 0<=source<=t<=min(31,source+8),'slot deadline')
    opening=edge-(t-source)*scale
    need(opening+500<=received<=admit<=opening+199500 and admit<=tx
         and edge<=tx<=rx_by and rx_by+500<edge+scale,'unbounded local event')
    return dict(point_ns=tx-admit,interval_ns=[tx-admit-500,tx-received+500],
                from_slot_ns=tx-opening,rx_upper_ns=rx_by+500,one_way=None,
                authorize=False)
