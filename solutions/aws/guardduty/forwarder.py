import logging
from datetime import datetime, timezone
import requests


DATE_FORMAT = '%Y-%m-%d %H:%M:%S'


class SlackHandler(logging.Handler):
    def __init__(self, webhook_url: str, metadata: dict):
        super().__init__(level=logging.ERROR)
        self.webhook_url = webhook_url
        self.metadata = metadata

    def emit(self, record):
        try:
            meta = self.metadata
            asctime = datetime.fromtimestamp(record.created, timezone.utc).strftime(DATE_FORMAT)

            # TODO: edit here to change the Slack message format
            text = f"[{asctime}] [{meta['org']}] [{meta['vendor']}/{meta['product']}] [{meta['region']}] {record.getMessage()}"

            response = requests.post(self.webhook_url, json={'text': text}, timeout=3)
            response.raise_for_status()
        except Exception:
            self.handleError(record)


class SiemHandler(logging.Handler):
    def __init__(self, endpoint_url: str, metadata: dict):
        super().__init__(level=logging.INFO)
        self.endpoint_url = endpoint_url
        self.metadata = metadata

    def emit(self, record):
        try:
            # TODO: edit here to change the SIEM event format
            event = {
                'timestamp': datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                'level': record.levelname,
                **self.metadata,
                'message': record.getMessage(),
                'count': getattr(record, 'count', None),
                'duration': getattr(record, 'duration', None),
            }

            response = requests.post(self.endpoint_url, json=event, timeout=3)
            response.raise_for_status()
        except Exception:
            self.handleError(record)


def logger(config: dict):
    log = logging.getLogger('soc-threatintel')
    log.setLevel(logging.INFO)

    info = config['metadata']
    managed = config['managedAccount']
    target = config['targetAccount']
    # TODO: add config values here to use them in the message (as meta['<key>'])
    metadata = {
        'org': info['org'],
        'vendor': info['vendor'],
        'product': info['product'],
        'managedAccountId': managed['id'],
        'region': managed['region'],
        'lambdaName': managed['lambdaName'],
        'schedulerRate': managed['schedulerRate'],
        'bucketName': managed['bucketName'],
        'bucketPrefix': managed['bucketPrefix'],
        'targetAccountId': target['id'],
        'gdThreatIntelSet': target['gdThreatIntelSet'],
        'gdMaxIocs': target['gdMaxIocs'],
    }
    if config.get('webhookUrl'):
        log.addHandler(SlackHandler(config['webhookUrl'], metadata))
    if config.get('siemEndpointUrl'):
        log.addHandler(SiemHandler(config['siemEndpointUrl'], metadata))
    return log
