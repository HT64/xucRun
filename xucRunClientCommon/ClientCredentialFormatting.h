// Purpose: Defines localized display text for credentials, approvals, and broker errors.
// Approach: Exposes the declarations, constants, and types consumed by the components that provide this behavior.
// Behavior: Formats broker contract types and timestamps without dialog or storage access.
#pragma once

#include <Windows.h>

#include <cstddef>
#include <string>

#include "ApprovalSerialization.h"
#include "BrokerContracts.h"
#include "ClientAccountIdentity.h"

namespace xucrun::credential_formatting
{
	enum class CredentialSelectionMode
	{
		Launch,
		ElevatedLaunch,
		ApprovalConfirmation,
		Delete,
		ResetApproval
	};

	std::wstring GetBrokerChallengeFailureMessage(
		const broker::ApprovalChallengeResult& result);
	std::wstring GetBrokerLaunchFailureMessage(
		const broker::ApprovalConfirmationResult& result);
	// Configuration-state refusals carry a transport error value that would mislead the user.
	bool ShouldShowBrokerFailureErrorCode(broker::ApprovalFailureReason reason);
	std::wstring FormatCredentialTimestamp(ULONGLONG timestamp);
	// Reorders a FormatCredentialTimestamp value so that text comparison is chronological.
	// Any other text, such as the not-available value, yields an empty key.
	inline std::wstring GetCredentialTimestampSortKey(const std::wstring& formatted)
	{
		if (formatted.size() != 19 || formatted[2] != L'.' || formatted[5] != L'.' ||
			formatted[10] != L' ')
		{
			return {};
		}
		return formatted.substr(6, 4) + formatted.substr(3, 2) +
			formatted.substr(0, 2) + formatted.substr(10);
	}
	std::wstring FormatAccountWithAdministratorMembership(
		const std::wstring& account,
		account_identity::AdministratorMembership membership);
	std::wstring GetCredentialSelectionTitle(CredentialSelectionMode mode);
	std::wstring GetResetApprovalSelectionHint(std::size_t approvalCount,
		const std::wstring& accountName);
	std::wstring FormatBrokerApprovalForReset(
		const approval::BrokerApprovalValue& approval);
	std::wstring FormatBrokerApprovalScope(
		const approval::BrokerApprovalValue& approval);
	std::wstring FormatExactInvocationBinding(
		const approval::BrokerApprovalValue& approval,
		const std::wstring& separator);
	// Describes the invocation binding of a stored approval. An approval without an exact
	// binding states what it leaves unbound and names universal interpreters as broad.
	std::wstring FormatInvocationBindingSummary(
		const approval::BrokerApprovalValue& approval,
		const std::wstring& separator);
	std::wstring FormatInvocationBindingDetails(
		const approval::BrokerApprovalValue& approval,
		const std::wstring& separator);
}