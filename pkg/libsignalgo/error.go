// mautrix-signal - A Matrix-signal puppeting bridge.
// Copyright (C) 2023 Sumner Evans
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package libsignalgo

/*
#include "./libsignal-ffi.h"
*/
import "C"
import (
	"fmt"
)

type ErrorCode int

func (e ErrorCode) Error() string {
	return fmt.Sprintf("libsignalgo.ErrorCode(%d)", int(e))
}

const (
	ErrorCodeUnknownError                                ErrorCode = C.SignalErrorCodeUnknownError
	ErrorCodeInvalidState                                ErrorCode = C.SignalErrorCodeInvalidState
	ErrorCodeInternalError                               ErrorCode = C.SignalErrorCodeInternalError
	ErrorCodeNullParameter                               ErrorCode = C.SignalErrorCodeNullParameter
	ErrorCodeInvalidArgument                             ErrorCode = C.SignalErrorCodeInvalidArgument
	ErrorCodeInvalidType                                 ErrorCode = C.SignalErrorCodeInvalidType
	ErrorCodeInvalidUtf8String                           ErrorCode = C.SignalErrorCodeInvalidUtf8String
	ErrorCodeCancelled                                   ErrorCode = C.SignalErrorCodeCancelled
	ErrorCodeProtobufError                               ErrorCode = C.SignalErrorCodeProtobufError
	ErrorCodeLegacyCiphertextVersion                     ErrorCode = C.SignalErrorCodeLegacyCiphertextVersion
	ErrorCodeUnknownCiphertextVersion                    ErrorCode = C.SignalErrorCodeUnknownCiphertextVersion
	ErrorCodeUnrecognizedMessageVersion                  ErrorCode = C.SignalErrorCodeUnrecognizedMessageVersion
	ErrorCodeInvalidMessage                              ErrorCode = C.SignalErrorCodeInvalidMessage
	ErrorCodeSealedSenderSelfSend                        ErrorCode = C.SignalErrorCodeSealedSenderSelfSend
	ErrorCodeInvalidKey                                  ErrorCode = C.SignalErrorCodeInvalidKey
	ErrorCodeInvalidSignature                            ErrorCode = C.SignalErrorCodeInvalidSignature
	ErrorCodeInvalidAttestationData                      ErrorCode = C.SignalErrorCodeInvalidAttestationData
	ErrorCodeFingerprintVersionMismatch                  ErrorCode = C.SignalErrorCodeFingerprintVersionMismatch
	ErrorCodeFingerprintParsingError                     ErrorCode = C.SignalErrorCodeFingerprintParsingError
	ErrorCodeUntrustedIdentity                           ErrorCode = C.SignalErrorCodeUntrustedIdentity
	ErrorCodeInvalidKeyIdentifier                        ErrorCode = C.SignalErrorCodeInvalidKeyIdentifier
	ErrorCodeSessionNotFound                             ErrorCode = C.SignalErrorCodeSessionNotFound
	ErrorCodeInvalidRegistrationId                       ErrorCode = C.SignalErrorCodeInvalidRegistrationId
	ErrorCodeInvalidSession                              ErrorCode = C.SignalErrorCodeInvalidSession
	ErrorCodeInvalidSenderKeySession                     ErrorCode = C.SignalErrorCodeInvalidSenderKeySession
	ErrorCodeInvalidProtocolAddress                      ErrorCode = C.SignalErrorCodeInvalidProtocolAddress
	ErrorCodeDuplicatedMessage                           ErrorCode = C.SignalErrorCodeDuplicatedMessage
	ErrorCodeCallbackError                               ErrorCode = C.SignalErrorCodeCallbackError
	ErrorCodeVerificationFailure                         ErrorCode = C.SignalErrorCodeVerificationFailure
	ErrorCodeUsernameCannotBeEmpty                       ErrorCode = C.SignalErrorCodeUsernameCannotBeEmpty
	ErrorCodeUsernameCannotStartWithDigit                ErrorCode = C.SignalErrorCodeUsernameCannotStartWithDigit
	ErrorCodeUsernameMissingSeparator                    ErrorCode = C.SignalErrorCodeUsernameMissingSeparator
	ErrorCodeUsernameBadDiscriminatorCharacter           ErrorCode = C.SignalErrorCodeUsernameBadDiscriminatorCharacter
	ErrorCodeUsernameBadNicknameCharacter                ErrorCode = C.SignalErrorCodeUsernameBadNicknameCharacter
	ErrorCodeUsernameTooShort                            ErrorCode = C.SignalErrorCodeUsernameTooShort
	ErrorCodeUsernameTooLong                             ErrorCode = C.SignalErrorCodeUsernameTooLong
	ErrorCodeUsernameLinkInvalidEntropyDataLength        ErrorCode = C.SignalErrorCodeUsernameLinkInvalidEntropyDataLength
	ErrorCodeUsernameLinkInvalid                         ErrorCode = C.SignalErrorCodeUsernameLinkInvalid
	ErrorCodeUsernameDiscriminatorCannotBeEmpty          ErrorCode = C.SignalErrorCodeUsernameDiscriminatorCannotBeEmpty
	ErrorCodeUsernameDiscriminatorCannotBeZero           ErrorCode = C.SignalErrorCodeUsernameDiscriminatorCannotBeZero
	ErrorCodeUsernameDiscriminatorCannotBeSingleDigit    ErrorCode = C.SignalErrorCodeUsernameDiscriminatorCannotBeSingleDigit
	ErrorCodeUsernameDiscriminatorCannotHaveLeadingZeros ErrorCode = C.SignalErrorCodeUsernameDiscriminatorCannotHaveLeadingZeros
	ErrorCodeUsernameDiscriminatorTooLarge               ErrorCode = C.SignalErrorCodeUsernameDiscriminatorTooLarge
	ErrorCodeIoError                                     ErrorCode = C.SignalErrorCodeIoError
	ErrorCodeInvalidMediaInput                           ErrorCode = C.SignalErrorCodeInvalidMediaInput
	ErrorCodeUnsupportedMediaInput                       ErrorCode = C.SignalErrorCodeUnsupportedMediaInput
	ErrorCodeConnectionTimedOut                          ErrorCode = C.SignalErrorCodeConnectionTimedOut
	ErrorCodeNetworkProtocol                             ErrorCode = C.SignalErrorCodeNetworkProtocol
	ErrorCodeRateLimited                                 ErrorCode = C.SignalErrorCodeRateLimited
	ErrorCodeWebSocket                                   ErrorCode = C.SignalErrorCodeWebSocket
	ErrorCodeCdsiInvalidToken                            ErrorCode = C.SignalErrorCodeCdsiInvalidToken
	ErrorCodeConnectionFailed                            ErrorCode = C.SignalErrorCodeConnectionFailed
	ErrorCodeChatServiceInactive                         ErrorCode = C.SignalErrorCodeChatServiceInactive
	ErrorCodeRequestTimedOut                             ErrorCode = C.SignalErrorCodeRequestTimedOut
	ErrorCodeRateLimitChallenge                          ErrorCode = C.SignalErrorCodeRateLimitChallenge
	ErrorCodePossibleCaptiveNetwork                      ErrorCode = C.SignalErrorCodePossibleCaptiveNetwork
	ErrorCodeSvrDataMissing                              ErrorCode = C.SignalErrorCodeSvrDataMissing
	ErrorCodeSvrRestoreFailed                            ErrorCode = C.SignalErrorCodeSvrRestoreFailed
	ErrorCodeSvrRotationMachineTooManySteps              ErrorCode = C.SignalErrorCodeSvrRotationMachineTooManySteps
	ErrorCodeSvrRequestFailed                            ErrorCode = C.SignalErrorCodeSvrRequestFailed
	ErrorCodeAppExpired                                  ErrorCode = C.SignalErrorCodeAppExpired
	ErrorCodeDeviceDeregistered                          ErrorCode = C.SignalErrorCodeDeviceDeregistered
	ErrorCodeConnectionInvalidated                       ErrorCode = C.SignalErrorCodeConnectionInvalidated
	ErrorCodeConnectedElsewhere                          ErrorCode = C.SignalErrorCodeConnectedElsewhere
	ErrorCodeBackupValidation                            ErrorCode = C.SignalErrorCodeBackupValidation
	ErrorCodeRegistrationInvalidSessionId                ErrorCode = C.SignalErrorCodeRegistrationInvalidSessionId
	ErrorCodeRegistrationUnknown                         ErrorCode = C.SignalErrorCodeRegistrationUnknown
	ErrorCodeRegistrationSessionNotFound                 ErrorCode = C.SignalErrorCodeRegistrationSessionNotFound
	ErrorCodeRegistrationNotReadyForVerification         ErrorCode = C.SignalErrorCodeRegistrationNotReadyForVerification
	ErrorCodeRegistrationSendVerificationCodeFailed      ErrorCode = C.SignalErrorCodeRegistrationSendVerificationCodeFailed
	ErrorCodeRegistrationCodeNotDeliverable              ErrorCode = C.SignalErrorCodeRegistrationCodeNotDeliverable
	ErrorCodeRegistrationSessionUpdateRejected           ErrorCode = C.SignalErrorCodeRegistrationSessionUpdateRejected
	ErrorCodeRegistrationCredentialsCouldNotBeParsed     ErrorCode = C.SignalErrorCodeRegistrationCredentialsCouldNotBeParsed
	ErrorCodeRegistrationDeviceTransferPossible          ErrorCode = C.SignalErrorCodeRegistrationDeviceTransferPossible
	ErrorCodeRegistrationRecoveryVerificationFailed      ErrorCode = C.SignalErrorCodeRegistrationRecoveryVerificationFailed
	ErrorCodeRegistrationLock                            ErrorCode = C.SignalErrorCodeRegistrationLock
	ErrorCodeKeyTransparencyError                        ErrorCode = C.SignalErrorCodeKeyTransparencyError
	ErrorCodeKeyTransparencyVerificationFailed           ErrorCode = C.SignalErrorCodeKeyTransparencyVerificationFailed
	ErrorCodeRequestUnauthorized                         ErrorCode = C.SignalErrorCodeRequestUnauthorized
	ErrorCodeMismatchedDevices                           ErrorCode = C.SignalErrorCodeMismatchedDevices
)

type SignalError struct {
	Code    ErrorCode
	Message string
}

func (e *SignalError) Error() string {
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

func (e *SignalError) Unwrap() error {
	return e.Code
}

func (ctx *CallbackContext) wrapError(signalError *C.SignalFfiError) error {
	if signalError == nil {
		return nil
	}

	defer C.signal_error_free(signalError)

	errorType := C.signal_error_get_type(signalError)
	if ErrorCode(errorType) == ErrorCodeCallbackError {
		return ctx.Error
	} else {
		return wrapSignalError(signalError, errorType)
	}
}

func wrapError(signalError *C.SignalFfiError) error {
	if signalError == nil {
		return nil
	}

	defer C.signal_error_free(signalError)

	return wrapSignalError(signalError, C.signal_error_get_type(signalError))
}

func wrapSignalError(signalError *C.SignalFfiError, errorType C.uint32_t) error {
	var messageBytes C.SignalCStringPtr
	getMessageError := C.signal_error_get_message(&messageBytes, signalError)
	if getMessageError != nil {
		// Ignore any errors from this, it will just end up being an empty string.
		C.signal_error_free(getMessageError)
	}
	return &SignalError{Code: ErrorCode(errorType), Message: CopyCStringToString(messageBytes)}
}
