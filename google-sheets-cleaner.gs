/**
 * VeloxAPI v3.0 — Google Sheets Email & Lead Cleaner
 * Official Website: https://github.io
 * Get your Free API Key on RapidAPI: https://rapidapi.com
 */

const VELOX_RAPIDAPI_KEY = "YOUR_RAPIDAPI_KEY_HERE";

function onOpen() {
  SpreadsheetApp.getUi()
    .createMenu("⚡ VeloxAPI Cleaner")
    .addItem("Verify Selected Emails", "verifySelectedEmails")
    .addToUi();
}

function verifySelectedEmails() {
  const sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  const range = sheet.getActiveRange();
  const values = range.getValues();
  const startRow = range.getRow();
  const startCol = range.getColumn();

  sheet.getRange(startRow, startCol + 1).setValue("Velox Status");
  sheet.getRange(startRow, startCol + 2).setValue("AI Quality Score");
  sheet.getRange(startRow, startCol + 3).setValue("Suggested Fix");

  for (let i = 0; i < values.length; i++) {
    const email = String(values[i][0]).trim();
    if (!email || !email.includes("@")) continue;

    const url = "https://onrender.com" + encodeURIComponent(email);
    const options = {
      method: "get",
      headers: {
        "x-api-secret": VELOX_RAPIDAPI_KEY
      },
      muteHttpExceptions: true
    };

    try {
      const response = UrlFetchApp.fetch(url, options);
      const data = JSON.parse(response.getContentText());
      const status = data.is_valid ? "VALID" : "INVALID";
      const score = data.quality_score !== undefined ? data.quality_score : "";
      const suggestion = data.did_you_mean || "";

      sheet.getRange(startRow + i, startCol + 1).setValue(status);
      sheet.getRange(startRow + i, startCol + 2).setValue(score);
      sheet.getRange(startRow + i, startCol + 3).setValue(suggestion);
    } catch (e) {
      sheet.getRange(startRow + i, startCol + 1).setValue("ERROR");
    }
  }
}
