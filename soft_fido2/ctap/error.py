'''Wrapper for rsp status code.'''

class CtapError(BaseException):

    def __init__(self, status_code):
        super(BaseException).__init__()
        self.status = status_code