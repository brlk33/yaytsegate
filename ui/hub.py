"""One application-wide event filter. Python is asked about every event of the program here, so there is a single
question («does anybody want this kind?») instead of one per feature."""
from PySide6.QtCore import QObject


class Hub(QObject):
    def __init__(self, app):
        super().__init__(app)
        self.routes = {}
        app.installEventFilter(self)

    def add(self, kinds, handler):
        """handler(watched, event) -> True when the event goes no further."""
        for kind in kinds:
            self.routes.setdefault(kind, []).append(handler)

    def eventFilter(self, watched, event):
        handlers = self.routes.get(event.type())
        if handlers is None:
            return False
        for handler in handlers:
            if handler(watched, event):
                return True
        return False


def hub(app):
    if not hasattr(app, "_hub"):
        app._hub = Hub(app)
    return app._hub
