from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class MyHandler(FileSystemEventHandler):
    @staticmethod
    def check(event) -> bool:
        return not event.is_directory

    def on_created(self, event) -> None:
        if self.check(event):
            print(event)

    def on_modified(self, event) -> None:
        if self.check(event):
            print(event)

    def on_deleted(self, event) -> None:
        if self.check(event):
            print(event)

    def on_moved(self, event) -> None:
        if self.check(event):
            print(event)
dirs = [
    "/home/user/test",
    "/etc/passwd",
    "/etc/hosts"
]

handler = MyHandler()
observer = Observer()

for path in dirs:
    observer.schedule(handler, path=path, recursive=True)

observer.start()

try:
    while observer.is_alive():
        observer.join(1)
finally:
    observer.stop()
    observer.join()