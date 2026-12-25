package com.trustrail.api.authorization;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record ApprovalChallengeRequest(@NotBlank @Pattern(regexp = "APPROVE|REJECT") String decision) {
}
