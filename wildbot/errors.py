class WILDBOTError(Exception):
    pass


class ScanError(WILDBOTError):
    pass


class ValidationError(WILDBOTError):
    pass


class ConfigLoadError(WILDBOTError):
    pass


class HttpCompareError(WILDBOTError):
    pass


class DirectoryCreationError(WILDBOTError):
    pass


class DirectoryDeletionError(WILDBOTError):
    pass


class NTLMError(WILDBOTError):
    pass


class InteractshError(WILDBOTError):
    pass


class WordlistError(WILDBOTError):
    pass


class PresetNotFoundError(WILDBOTError):
    pass


class EnableModuleError(WILDBOTError):
    pass


class EnableFlagError(WILDBOTError):
    pass


class WILDBOTArgumentError(WILDBOTError):
    pass


class PresetConditionError(WILDBOTError):
    pass


class PresetAbortError(PresetConditionError):
    pass


class WebError(WILDBOTError):
    pass


class DNSError(WILDBOTError):
    pass


class ExcavateError(WILDBOTError):
    pass


class ASNResolutionError(WILDBOTError):
    pass
