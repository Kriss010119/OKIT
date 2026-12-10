from collections import deque
from threading import Lock
from typing import Dict, Optional

from ru.hse.Account import Account
from ru.hse.IAccountDataSource import IAccountDataSource
from ru.hse.IAuthorizationSource import IAuthorizationSource
from ru.hse.OperationException import OperationException
from ru.hse.OperationResponse import OperationResponse


class AccountManager:
    def __init__(
        self, serv: IAuthorizationSource, server_accounts_data: IAccountDataSource
    ):
        self.server_auth_data: Optional[IAuthorizationSource] = None
        self.server_accounts_data: Optional[IAccountDataSource] = None
        self.exceptions_list: deque[OperationException] = deque()
        self.accounts_lock = Lock()
        self.exceptions_lock = Lock()
        self.active_accounts: Dict[str, Account] = {}
        self.init(serv, server_accounts_data)

    @staticmethod
    def get_encoded_password(password: str) -> Optional[str]:
        return f"encoded_{password}" if password else None

    def init(self, auth_source: IAuthorizationSource, data_source: IAccountDataSource):
        if self.server_auth_data or self.server_accounts_data:
            raise OperationException(
                OperationResponse(code=OperationResponse.ALREADY_INITIATED)
            )
        if not auth_source or not data_source:
            raise OperationException(
                OperationResponse(code=OperationResponse.NULL_ARGUMENT)
            )
        self.server_auth_data = auth_source
        self.server_accounts_data = data_source

    def _handle_response(
        self, response: OperationResponse, is_login: bool = False
    ) -> Optional[Account]:
        if response.code == OperationResponse.SUCCEED:
            account = response.body
            if account:
                account.init_data_storage(self.server_accounts_data)
            return account

        error_codes = {
            OperationResponse.CONNECTION_ERROR,
            OperationResponse.UNDEFINED_ERROR,
            OperationResponse.INCORRECT_RESPONSE,
            OperationResponse.ALREADY_LOGGED,
        }
        if is_login:
            error_codes.add(OperationResponse.NO_USER_INCORRECT_PASSWORD)

        if response.code in error_codes:
            self.register_exception(OperationException(response))
        else:
            self.register_exception(
                OperationException(
                    OperationResponse(OperationResponse.INCORRECT_RESPONSE, response)
                )
            )
        return None

    def register(self, login: str, password: str) -> Optional[Account]:
        if not login or not password:
            self.register_exception(
                OperationException(
                    OperationResponse(code=OperationResponse.NULL_ARGUMENT)
                )
            )
            return None

        with self.accounts_lock:
            if self.active_accounts.get(login):
                self.register_exception(
                    OperationException(
                        OperationResponse(code=OperationResponse.ALREADY_INITIATED)
                    )
                )
                return None

            hashed = self.get_encoded_password(password)
            if hashed is None:
                return None
            response = self.call_register(login, hashed)
            account = self._handle_response(response)
            if account:
                self.active_accounts[login] = account
            return account

    def login(self, login: str, password: str) -> Optional[Account]:
        if not login or not password:
            self.register_exception(
                OperationException(
                    OperationResponse(code=OperationResponse.NULL_ARGUMENT)
                )
            )
            return None

        with self.accounts_lock:
            active_account = self.active_accounts.get(login)
            if active_account:
                self.register_exception(
                    OperationException(
                        OperationResponse(
                            code=OperationResponse.ALREADY_LOGGED,
                            body=active_account.active_session,
                        )
                    )
                )
                return None

            hashed = self.get_encoded_password(password)
            if hashed is None:
                return None
            response = self.call_login(login, hashed)
            account = self._handle_response(response, is_login=True)
            if account:
                self.active_accounts[login] = account
            return account

    def call_register(self, login: str, password: str) -> OperationResponse:
        if self.server_auth_data is None:
            raise RuntimeError("server_auth_data is not initialized")
        response = self.server_auth_data.register(login, password)
        if response.code == OperationResponse.SUCCEED:
            answer = response.body
            if isinstance(answer, int):
                account = Account(login)
                account.active_session = answer
                return OperationResponse(code=OperationResponse.SUCCEED, body=account)
        return response

    def call_login(self, login: str, password: str) -> OperationResponse:
        if self.server_auth_data is None:
            raise RuntimeError("server_auth_data is not initialized")
        response = self.server_auth_data.login(login, password)
        if response.code == OperationResponse.SUCCEED:
            answer = response.body
            if isinstance(answer, int):
                account = Account(login)
                account.active_session = answer
                return OperationResponse(code=OperationResponse.SUCCEED, body=account)
        return response

    def call_logout(self, account: Account) -> OperationResponse:
        if self.server_auth_data is None:
            raise RuntimeError("server_auth_data is not initialized")
        session = account.get_active_session()
        if not session:
            return OperationResponse(code=OperationResponse.NOT_LOGGED)
        response = self.server_auth_data.logout(account.get_login(), session)
        return response

    def logout(self, account: Account) -> bool:
        if not account or not account.get_login():
            self.register_exception(
                OperationException(
                    OperationResponse(code=OperationResponse.NULL_ARGUMENT)
                )
            )
            return False
        active_account = self.active_accounts.get(account.get_login())
        if not active_account:
            self.register_exception(
                OperationException(OperationResponse(code=OperationResponse.NOT_LOGGED))
            )
            return False
        response = self.call_logout(active_account)
        if response.code == OperationResponse.SUCCEED:
            del self.active_accounts[account.get_login()]
            return True
        else:
            self.register_exception(OperationException(response))
        return False

    def register_exception(self, exception: OperationException):
        with self.exceptions_lock:
            self.exceptions_list.append(exception)

    def get_exceptions(self) -> list[OperationException]:
        with self.exceptions_lock:
            return list(self.exceptions_list)
