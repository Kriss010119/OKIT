import secrets
from typing import Optional

from ru.hse.IAccountDataSource import IAccountDataSource
from ru.hse.OperationResponse import OperationResponse


class Account:
    def __init__(self, login: str):
        self.storage: "Optional[IAccountDataSource]" = None
        self.login = login
        self._private_key = [""] * 256
        self.active_session: Optional[int] = None

        r = secrets.SystemRandom()
        for i in range(len(self._private_key)):
            self._private_key[i] = f"{r.getrandbits(64)} {r.random()}"

    def get_login(self) -> str:
        return self.login

    def get_active_session(self) -> Optional[int]:
        return self.active_session

    def _check_prerequisites(self) -> Optional[OperationResponse]:
        if self.storage is None:
            return OperationResponse.CONNECTION_ERROR_RESPONSE
        if self.active_session is None:
            return OperationResponse.NOT_LOGGED_RESPONSE
        return None

    def helper(self, response: OperationResponse) -> OperationResponse:
        if response.code == OperationResponse.CONNECTION_ERROR:
            return OperationResponse.CONNECTION_ERROR_RESPONSE
        if response.code == OperationResponse.NOT_LOGGED:
            return OperationResponse.NOT_LOGGED_RESPONSE
        if response.code == OperationResponse.INCORRECT_SESSION:
            return OperationResponse.INCORRECT_SESSION_RESPONSE
        if response.code == OperationResponse.UNDEFINED_ERROR:
            return response
        if response.code in (
            OperationResponse.SUCCEED,
            OperationResponse.NO_MONEY,
        ):
            if isinstance(response.body, float):
                return OperationResponse(response.code, response.body)
        return OperationResponse(OperationResponse.INCORRECT_RESPONSE, response)

    def withdraw(self, amount: float) -> OperationResponse:
        error = self._check_prerequisites()
        if error:
            return error
        if self.storage is None:
            raise RuntimeError("storage is not initialized")
        if self.active_session is None:
            raise RuntimeError("active session is not initialized")
        response = self.storage.withdraw(self.login, self.active_session, amount)
        return self.helper(response)

    def deposit(self, amount: float) -> OperationResponse:
        error = self._check_prerequisites()
        if error:
            return error
        if self.storage is None:
            raise RuntimeError("storage is not initialized")
        if self.active_session is None:
            raise RuntimeError("active session is not initialized")
        response = self.storage.deposit(self.login, self.active_session, amount)
        return self.helper(response)

    def get_balance(self) -> OperationResponse:
        error = self._check_prerequisites()
        if error:
            return error
        if self.storage is None:
            raise RuntimeError("storage is not initialized")
        if self.active_session is None:
            raise RuntimeError("active session is not initialized")
        response = self.storage.get_balance(self.login, self.active_session)
        return self.helper(response)

    def init_data_storage(self, accounts_data: IAccountDataSource):
        self.storage = accounts_data
