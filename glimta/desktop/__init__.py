"""The desktop window: a GTK4 window showing the local web interface.

It does NOT bundle the application. The server is the same `glimta` command a
terminal user runs; this package starts it as a child process, waits for it to
answer, and points a WebKitGTK view at it. See main.py for what it does about
a server it did not start.
"""
