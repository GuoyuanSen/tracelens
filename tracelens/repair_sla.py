"""Repair SLA in continuous Unix seconds. The caller owns the clock and delivery."""
from .tdp import AppError


DEFAULTS = {'P1': 1440, 'P2': 4320, 'P3': 10080, 'P4': 43200}
_AWAITING = ('submitted', 'verified', 'failed', 'inconclusive')


def minutes_for(priority, minutes=None):
    """Resolve the duration once, at creation. Explicit values are whole minutes."""
    if not isinstance(priority, str) or priority not in DEFAULTS:
        raise AppError('整改优先级须为 P1 至 P4。')
    if minutes is None:
        minutes = DEFAULTS[priority]
    if type(minutes) is not int or not 1 <= minutes <= 43200:
        raise AppError('整改时限须为 1 至 43200 之间的整数分钟。')
    return minutes


def describe(order, now):
    """Use the original interval across every assignment and review round.

    An open order runs out of time at due. A review completed exactly at due
    still meets the deadline. A receipt or a successful check never stops time.
    """
    if not isinstance(order, dict):
        raise AppError('整改工单格式无效。')
    created, due = order.get('created'), order.get('due')
    if (type(created) is not int or type(due) is not int or type(now) is not int
            or not 0 <= created < due or now < 0):
        raise AppError('整改工单时间无效。')
    warning_at = due - min((due - created) // 5, 86400)
    state = order.get('state')
    end = now
    if state in ('closed', 'cancelled'):
        closed = order.get('closed', 0)
        if type(closed) is not int or (closed and closed < created) or (state == 'closed' and not closed):
            raise AppError('整改工单结束时间无效。')
        end = closed or now
        if state == 'cancelled':
            status = 'excluded'
        else:
            status = 'met' if end <= due else 'missed'
    elif state == 'assigned' or state in _AWAITING:
        if now >= due:
            status = 'overdue'
        elif now >= warning_at:
            status = 'warning'
        else:
            status = 'normal'
    else:
        raise AppError('整改工单状态无效。')
    return dict(state=status, remaining=due - end, warning_at=warning_at, elapsed=max(0, end - created))


def summary(orders, now):
    """Count every order once in total. Only reviewed closures enter the rate.

    Awaiting review and deadline alerts are overlapping subsets of active.
    Cancelled orders count only towards total and cancelled.
    """
    counts = dict(total=0, active=0, warning=0, overdue=0, awaiting=0,
                  closed=0, met=0, missed=0, cancelled=0, rate=None)
    for order in orders:
        status = describe(order, now)['state']
        counts['total'] += 1
        if status == 'excluded':
            counts['cancelled'] += 1
        elif status in ('met', 'missed'):
            counts['closed'] += 1
            counts[status] += 1
        else:
            counts['active'] += 1
            if order['state'] in _AWAITING:
                counts['awaiting'] += 1
            if status in ('warning', 'overdue'):
                counts[status] += 1
    if counts['closed']:
        counts['rate'] = round(100 * counts['met'] / counts['closed'], 1)
    return counts


def due_notice(order, now):
    """Return only the current unsent stage. Never backfill a skipped warning."""
    stage = describe(order, now)['state']
    if stage not in ('warning', 'overdue'):
        return None
    notified = order.get('notified', [])
    if not isinstance(notified, list):
        raise AppError('整改工单提醒记录无效。')
    if 'overdue' in notified or stage in notified:
        return None
    return stage
