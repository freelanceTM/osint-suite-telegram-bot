from aiogram.fsm.state import State, StatesGroup


class ScanStates(StatesGroup):
    waiting_for_username = State()
    waiting_for_username_sherlock = State()
    waiting_for_email = State()
    waiting_for_leak_email = State()
    waiting_for_domain = State()
    waiting_for_infra = State()
    waiting_for_phone = State()
    waiting_for_google = State()
    waiting_for_exif = State()
    waiting_for_auto = State()
