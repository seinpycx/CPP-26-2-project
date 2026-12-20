#include <iostream> // 콘솔 화면에 안내를 출력하고 사용자 입력을 받음
#include <fstream>  // 설정 정보를 파일에서 읽고 파일에 저장함
#include <string>   // 문자열 자료형을 사용함
#include <vector>   // 여러 다이어리 항목을 순서대로 저장함
#include <sstream>  // 숫자 형태의 검증값을 문자열로 바꿈
#include <cstdlib>  // 난수 생성과 운영체제 계정 이름 확인에 사용함
#include <ctime>    // 로그 시각과 난수 초기값에 현재 시간을 사용함
#include <stdexcept> // 문자열 숫자 변환에서 발생하는 예외를 처리함
#include <limits>   // 다이어리 번호가 정수 범위를 넘는지 확인함

using namespace std;

// 계정 설정을 저장할 파일 이름을 한 곳에서 관리함
const string SETTINGS_FILE = "diary_settings.txt";

// 보안 로그를 저장할 파일 이름을 정함
const string LOG_FILE = "diary_security.log";

// 로그인, 본인 확인, 공통 비밀키 확인에 허용할 최대 입력 횟수를 정함
const int MAX_ATTEMPTS = 5;

// 마스터키 입력에 허용할 최대 횟수를 정함
const int MAX_MASTER_ATTEMPTS = 3;

// 현재 시각을 보안 로그에 저장할 문자열로 변환함
string GetCurrentTimestamp() {
    time_t current_time = time(0);
    const char* time_text = ctime(&current_time);

    if (time_text == 0) {
        return "시간 확인 실패";
    }

    string timestamp = time_text;
    if (timestamp != "" && timestamp[timestamp.length() - 1] == '\n') {
        timestamp.erase(timestamp.length() - 1);
    }
    return timestamp;
}

// 현재 프로그램을 실행한 운영체제 계정 이름을 확인함
// 이 이름은 로컬 실행 계정이며 외부 접속 IP와 구분함
string GetOperatingSystemUser() {
    const char* user_name = getenv("USERNAME");

    // Windows 계정 이름을 읽지 못하면 다른 운영체제의 환경 변수도 확인함
    if (user_name == 0 || user_name[0] == '\0') {
        user_name = getenv("USER");
    }

    if (user_name == 0 || user_name[0] == '\0') {
        return "알 수 없음";
    }

    return string(user_name);
}

// 주요 보안 동작을 순번과 함께 파일에 기록하고 조회하는 클래스임
class SecurityLogger {
private:
    // 보안 로그 파일에 부여할 다음 순번을 저장함
    int next_log_number;

    // 기존 로그 줄 수를 세어 다음 순번을 이어서 사용함
    void LoadNextLogNumber() {
        ifstream input_file(LOG_FILE);
        string saved_line;
        next_log_number = 1;

        while (getline(input_file, saved_line)) {
            next_log_number++;
        }
    }

public:
    // 프로그램을 시작할 때 이전 로그를 확인해 다음 순번을 준비함
    SecurityLogger() {
        LoadNextLogNumber();
    }

    // 시각, 운영체제 계정, 동작, 결과, 시도 횟수, 관련 항목 번호를 로그 파일에 덧붙임
    void Record(const string& action, const string& result, int entry_number = 0,
                int attempt_number = 0, int max_attempts = 0) {
        ofstream output_file(LOG_FILE, ios::app);

        if (!output_file.is_open()) {
            cout << "보안 로그 파일을 열 수 없습니다.\n";
            return;
        }

        output_file << next_log_number << " | "
                    << GetCurrentTimestamp() << " | "
                    << "LOCAL 계정 " << GetOperatingSystemUser() << " | "
                    << action << " | "
                    << result << " | ";

        // 인증 시도와 관련된 로그에만 현재 시도 횟수를 기록함
        if (max_attempts > 0) {
            output_file << attempt_number << "/" << max_attempts;
        } else {
            output_file << "-";
        }

        output_file << " | ";

        // 항목 번호가 없는 로그인 로그는 0 대신 -로 표시함
        if (entry_number > 0) {
            output_file << entry_number;
        } else {
            output_file << "-";
        }
        output_file << '\n';

        // 파일을 닫은 뒤 실제 저장 결과를 확인함
        output_file.close();
        if (output_file) {
            next_log_number++;
        } else {
            cout << "보안 로그를 저장하지 못했습니다.\n";
        }
    }

    // 저장된 로그를 처음부터 순서대로 화면에 출력함
    void ShowLogs() const {
        ifstream input_file(LOG_FILE);
        if (!input_file.is_open()) {
            cout << "보안 로그 파일을 열 수 없습니다.\n";
            return;
        }

        string saved_line;
        bool has_log = false;

        while (getline(input_file, saved_line)) {
            cout << saved_line << '\n';
            has_log = true;
        }

        if (!has_log) {
            cout << "저장된 보안 로그가 없습니다.\n";
        }

        if (input_file.bad()) {
            cout << "보안 로그 파일을 읽는 중 오류가 발생했습니다.\n";
        }
    }
};

// 로그인과 초기 설정, 본인 확인, 마스터키, 공통 다이어리 비밀키를 관리함
// 설정 정보의 저장과 불러오기 및 로그인 인증을 담당함
class LoginManager {
private:
    // 다이어리에 로그인할 때 사용할 비밀번호를 메모리에 보관함
    string login_password;

    // 로그인 비밀번호 원문 대신 설정 파일과 비교할 검증값을 보관함
    string login_password_verifier;

    // 선택한 본인 확인 질문의 번호를 1부터 5까지 저장함
    int question_number = 0;

    // 사용자가 설정한 본인 확인 답변을 보관함
    string security_answer;

    // 본인 확인 답변 원문 대신 설정 파일과 비교할 검증값을 보관함
    string security_answer_verifier;

    // 잠긴 다이어리 복구에 사용할 숫자 네 자리 마스터키를 보관함
    string master_key;

    // 마스터키 원문 대신 설정 파일과 비교할 검증값을 보관함
    string master_key_verifier;

    // 현재 프로그램 실행 중에 사용할 공통 다이어리 비밀키를 보관함
    // 프로그램이 종료되면 메모리에서 사라지고 설정 파일에는 원문을 저장하지 않음
    string diary_secret_key;

    // 비밀키 원문 대신 저장해 두고 나중에 입력값이 같은지 비교할 검증값을 보관함
    string diary_key_verifier;

    // 예전 설정 파일을 새 형식으로 한 번 바꿔야 하는지 표시함
    bool settings_need_migration = false;

    // 문자열의 모든 문자가 허용한 ASCII 영문자, 숫자, 기호인지 확인함
    bool ContainsOnlyAllowedCharacters(const string& text) const {
        // int 반복문으로 문자열의 글자 위치를 처음부터 끝까지 확인함
        for (int i = 0; i < text.length(); i++) {
            // 현재 위치에 있는 글자 하나를 char 변수에 담아 검사함
            char ch = text[i];

            // 현재 문자가 영문 대문자 범위 A부터 Z까지인지 확인함
            bool is_uppercase = (ch >= 'A' && ch <= 'Z');

            // 현재 문자가 영문 소문자 범위 a부터 z까지인지 확인함
            bool is_lowercase = (ch >= 'a' && ch <= 'z');

            // 현재 문자가 숫자 범위 0부터 9까지인지 확인함
            bool is_digit = (ch >= '0' && ch <= '9');

            // ASCII에서 공백 다음부터 영문자 직전까지의 기호 범위를 확인함
            // 여러 범위로 나눈 이유는 중간에 있는 숫자와 영문자를 기호에 포함하지 않기 위함임
            bool is_symbol = (ch >= '!' && ch <= '/') ||
                            (ch >= ':' && ch <= '@') ||
                            (ch >= '[' && ch <= '`') ||
                            (ch >= '{' && ch <= '~');

            // 네 가지 허용 종류 어디에도 속하지 않으면 허용하지 않는 문자가 포함된 것이므로 실패 처리함
            if (!is_uppercase && !is_lowercase && !is_digit && !is_symbol) {
                return false;
            }
        }

        // 모든 문자가 허용 범위에 있으면 성공 처리함
        return true;
    }

    // 마스터키가 숫자 네 자리로만 이루어졌는지 확인함
    bool IsFourDigitMasterKey(const string& key) const {
        // 글자 수가 네 자리가 아니면 바로 실패 처리함
        if (key.length() != 4) {
            return false;
        }

        // 네 글자를 하나씩 확인해 숫자 범위 밖의 문자가 있는지 검사함
        for (string::size_type i = 0; i < key.length(); i++) {
            if (key[i] < '0' || key[i] > '9') {
                return false;
            }
        }

        // 길이와 모든 글자 검사를 통과했으므로 올바른 마스터키로 처리함
        return true;
    }

    // FNV-1a 계산으로 입력 문자열의 검증값을 만듦
    // 같은 입력은 같은 검증값이 되므로 원문 대신 저장해 입력값을 비교할 때 사용함
    // 암호화나 안전한 비밀번호 해시는 아니며 서로 다른 입력이 같은 값이 될 수도 있음
    string CalculateVerifier(const string& text) const {
        // FNV-1a는 입력값 비교용 검증 계산이며 암호화용 비밀번호 해시와 구분해 사용함
        // FNV-1a 64비트 계산을 시작할 때 사용하는 고정 기준값으로 사용함
        // 이 숫자는 비밀키나 논스가 아니라 검증값 계산의 시작점으로 사용함
        // 숫자 끝의 ULL은 이 정수를 unsigned long long 형식으로 다루도록 지정함
        const unsigned long long FNV_OFFSET_BASIS = 14695981039346656037ULL;

        // FNV-1a 64비트 방식에서 각 글자의 값을 섞을 때 곱하는 고정 상수로 사용함
        // 사용자가 입력한 숫자가 아니라 FNV-1a 계산 규칙에 정해진 값을 사용함
        // 이 숫자 끝의 ULL도 아래 상수를 unsigned long long 형식으로 다루도록 지정함
        const unsigned long long FNV_PRIME = 1099511628211ULL;

        // 검증 계산을 FNV-1a의 시작 기준값에서 시작함
        unsigned long long verifier = FNV_OFFSET_BASIS;

        // 입력 문자열을 이루는 각 글자를 순서대로 검증 계산에 반영함
        for (string::size_type i = 0; i < text.length(); i++) {
            // 현재 글자 값을 검증값과 XOR 연산하여 반영함
            // XOR는 두 비트가 다르면 1, 같으면 0으로 계산하는 비트 연산임
            verifier ^= static_cast<unsigned char>(text[i]);

            // 정해진 FNV 상수를 곱해 다음 글자에 영향을 주도록 값의 비트를 섞음
            // unsigned 정수의 범위를 넘으면 2의 64제곱을 기준으로 값이 순환함
            verifier *= FNV_PRIME;
        }

        // 설정 파일 한 줄에 저장하고 문자열끼리 비교할 수 있도록 계산 결과를 문자열로 변환함
        ostringstream result;
        result << verifier;
        return result.str();
    }

    // 저장된 질문 번호에 맞는 본인 확인 질문 문장을 반환함
    string GetSecurityQuestion() const {
        if (question_number == 1) return "가장 기억에 남는 선생님은?";
        if (question_number == 2) return "가장 기억에 남는 크리스마스 선물은?";
        if (question_number == 3) return "가장 좋아하는 메뉴는?";
        if (question_number == 4) return "먹지 못하는 음식은?";
        if (question_number == 5) return "가장 좋았던 여행 장소는?";
        return "";
    }

    // 로그인 비밀번호를 최대 다섯 번 입력받아 저장된 값과 비교하고 결과를 기록함
    bool EnterPassword(const string& prompt, SecurityLogger& security_log,
                       const string& log_action) const {
        string input_password;

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            cout << prompt;
            getline(cin, input_password);

            if (CheckLoginPassword(input_password)) {
                cout << "비밀번호가 확인되었습니다.\n";
                security_log.Record(log_action, "성공", 0, attempt, MAX_ATTEMPTS);
                return true;
            }

            security_log.Record(log_action, "실패", 0, attempt, MAX_ATTEMPTS);
            cout << "비밀번호가 틀렸습니다. 남은 횟수: "
                 << MAX_ATTEMPTS - attempt << "회\n";
        }

        return false;
    }

    // 선택한 본인 확인 질문의 답을 최대 다섯 번 확인하고 결과를 기록함
    bool VerifySecurityAnswer(SecurityLogger& security_log) const {
        string input_answer;

        cout << "\n본인 확인 질문: " << GetSecurityQuestion() << "\n";

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            cout << "답변을 입력하세요: ";
            getline(cin, input_answer);

            if (CalculateVerifier(input_answer) == security_answer_verifier) {
                cout << "본인 확인에 성공했습니다.\n";
                security_log.Record("본인 확인 답변", "성공", 0, attempt, MAX_ATTEMPTS);
                return true;
            }

            security_log.Record("본인 확인 답변", "실패", 0, attempt, MAX_ATTEMPTS);
            cout << "답변이 틀렸습니다. 남은 횟수: "
                 << MAX_ATTEMPTS - attempt << "회\n";
        }

        return false;
    }

public:
    // 설정 파일에서 저장해 둔 설정 정보를 정해진 순서대로 불러옴
    // 새 파일은 형식 표시, 로그인 검증값, 질문 번호, 답변 검증값, 마스터키 검증값, 다이어리 키 검증값 순서로 저장함
    // 예전 설정 파일은 원문을 읽어 검증값으로 바꾼 뒤 새 형식으로 다시 저장함
    bool LoadSettings() {
        // 설정 파일을 읽기 모드로 엶
        ifstream input_file(SETTINGS_FILE);

        // 파일이 없거나 열 수 없으면 저장된 설정이 없는 것으로 처리함
        if (!input_file.is_open()) {
            return false;
        }

        // 첫 번째 줄을 읽어 새 형식인지 예전 원문 형식인지 확인함
        string first_line;
        if (!getline(input_file, first_line) || first_line == "") {
            return false;
        }

        string saved_question_number;
        if (first_line == "DIARY_SETTINGS_V2") {
            // 새 형식 파일에서는 로그인 비밀번호 검증값을 읽음
            if (!getline(input_file, login_password_verifier) || login_password_verifier == "") {
                return false;
            }

            // 질문 번호와 나머지 검증값을 정해진 순서로 읽음
            if (!getline(input_file, saved_question_number) ||
                !getline(input_file, security_answer_verifier) ||
                !getline(input_file, master_key_verifier) ||
                !getline(input_file, diary_key_verifier)) {
                return false;
            }
        } else {
            // 예전 형식에서는 첫 줄이 로그인 비밀번호 원문이므로 메모리에서 검증값으로 바꿈
            login_password = first_line;
            login_password_verifier = CalculateVerifier(login_password);

            if (!getline(input_file, saved_question_number) ||
                !getline(input_file, security_answer) ||
                !getline(input_file, master_key) ||
                !getline(input_file, diary_key_verifier)) {
                return false;
            }

            // 예전 원문 설정을 다음 저장 때 검증값 형식으로 덮어쓰도록 표시함
            security_answer_verifier = CalculateVerifier(security_answer);
            master_key_verifier = CalculateVerifier(master_key);
            settings_need_migration = true;
        }

        // 질문 번호 문자를 해당 번호 값으로 바꿈
        if (saved_question_number == "1") question_number = 1;
        else if (saved_question_number == "2") question_number = 2;
        else if (saved_question_number == "3") question_number = 3;
        else if (saved_question_number == "4") question_number = 4;
        else if (saved_question_number == "5") question_number = 5;

        // 파일의 주요 설정을 읽었으므로 성공 처리함
        return true;
    }

    // 설정 정보를 정해진 줄 순서대로 설정 파일에 저장함
    // 비밀번호, 답변, 마스터키, 다이어리 비밀키의 원문 대신 검증값을 저장함
    bool SaveSettings() {
        // 같은 이름의 설정 파일을 쓰기 모드로 엶
        // 기존 내용은 새 설정으로 덮어씀
        ofstream output_file(SETTINGS_FILE);

        if (!output_file.is_open()) {
            cout << "설정 파일을 열 수 없습니다.\n";
            return false;
        }

        // 첫 번째 줄에 새 설정 형식 표시를 씀
        output_file << "DIARY_SETTINGS_V2" << '\n';

        // 두 번째 줄에 로그인 비밀번호 검증값을 씀
        output_file << login_password_verifier << '\n';

        // 세 번째 줄에 본인 확인 질문 번호를 씀
        output_file << question_number << '\n';

        // 네 번째 줄에 본인 확인 답변 검증값을 씀
        output_file << security_answer_verifier << '\n';

        // 다섯 번째 줄에 마스터키 검증값을 씀
        output_file << master_key_verifier << '\n';

        // 여섯 번째 줄에 다이어리 비밀키 검증값을 씀
        output_file << diary_key_verifier << '\n';

        // 버퍼의 내용까지 디스크에 기록되도록 파일을 닫은 뒤 결과를 확인함
        output_file.close();
        if (!output_file) {
            cout << "설정 정보를 파일에 저장하지 못했습니다.\n";
            return false;
        }

        settings_need_migration = false;

        // 인증에는 검증값만 필요하므로 메모리에서도 원문을 비움
        login_password = "";
        security_answer = "";
        master_key = "";

        return true;
    }

    // 최초 실행 때 로그인 비밀번호를 조건에 맞게 두 번 입력받아 설정함
    bool SetLoginPassword() {
        string password;
        string confirm_password;

        cout << "\n[로그인 비밀번호 조건]\n";
        cout << "- 6자 이상\n";
        cout << "- 공백 불가\n";
        cout << "- 영문 대소문자, 숫자, 기호만 사용 가능\n\n";

        while (true) {
            cout << "로그인 비밀번호를 설정하세요: ";
            getline(cin, password);

            if (password == "") {
                cout << "비밀번호는 비워둘 수 없습니다. 다시 입력하세요.\n\n";
                continue;
            }

            if (password.length() < 6) {
                cout << "비밀번호는 6자 이상이어야 합니다. 다시 입력하세요.\n\n";
                continue;
            }

            if (!ContainsOnlyAllowedCharacters(password)) {
                cout << "영문 대소문자, 숫자, 기호만 사용할 수 있습니다. 공백과 한글은 입력할 수 없습니다.\n\n";
                continue;
            }

            cout << "비밀번호를 한 번 더 입력하세요: ";
            getline(cin, confirm_password);

            if (password == confirm_password) {
                login_password = password;
                login_password_verifier = CalculateVerifier(password);
                cout << "로그인 비밀번호 설정이 완료되었습니다.\n";
                return true;
            }

            cout << "두 비밀번호가 일치하지 않습니다. 처음부터 다시 설정하세요.\n\n";
        }
    }

    // 다섯 가지 질문 중 하나를 선택하고 그 답을 설정함
    bool SetSecurityQuestionAndAnswer() {
        string choice;

        cout << "\n[본인 확인 질문 선택]\n";
        cout << "1. 가장 기억에 남는 선생님\n";
        cout << "2. 가장 기억에 남는 크리스마스 선물\n";
        cout << "3. 가장 좋아하는 메뉴\n";
        cout << "4. 먹지 못하는 음식\n";
        cout << "5. 가장 좋았던 여행 장소\n";

        while (true) {
            cout << "질문 번호를 선택하세요 (1~5): ";
            getline(cin, choice);

            if (choice == "1") question_number = 1;
            else if (choice == "2") question_number = 2;
            else if (choice == "3") question_number = 3;
            else if (choice == "4") question_number = 4;
            else if (choice == "5") question_number = 5;
            else {
                cout << "1부터 5까지의 번호를 입력하세요.\n";
                continue;
            }
            break;
        }

        while (true) {
            cout << GetSecurityQuestion() << "\n답변을 설정하세요: ";
            getline(cin, security_answer);

            if (security_answer != "") {
                security_answer_verifier = CalculateVerifier(security_answer);
                cout << "본인 확인 질문과 답변이 설정되었습니다.\n";
                return true;
            }
            cout << "답변은 비워둘 수 없습니다. 다시 입력하세요.\n";
        }
    }

    // 잠긴 다이어리 복구에 사용할 숫자 네 자리 마스터키를 설정함
    bool SetMasterKey() {
        string key;
        string confirm_key;

        while (true) {
            cout << "\n잠긴 다이어리 복구에 사용할 숫자 4자리 마스터키를 설정하세요: ";
            getline(cin, key);

            if (!IsFourDigitMasterKey(key)) {
                cout << "마스터키는 0~9 숫자 4자리로 입력하세요.\n";
                continue;
            }

            cout << "마스터키를 한 번 더 입력하세요: ";
            getline(cin, confirm_key);

            if (key == confirm_key) {
                master_key = key;
                master_key_verifier = CalculateVerifier(key);
                cout << "마스터키 설정이 완료되었습니다.\n";
                return true;
            }

            cout << "두 마스터키가 일치하지 않습니다. 다시 설정하세요.\n";
        }
    }

    // 모든 다이어리에 공통으로 사용할 비밀키를 한 번 설정하고 검증값을 만듦
    // 입력한 비밀키 원문은 현재 실행 중에만 메모리에 보관함
    bool SetDiarySecretKey() {
        string key;
        string confirm_key;

        cout << "\n[다이어리 공통 비밀키 조건]\n";
        cout << "- 6자 이상\n";
        cout << "- 공백 불가\n";
        cout << "- 영문 대소문자, 숫자, 기호만 사용 가능\n";
        cout << "- 로그인 비밀번호와 다른 값으로 설정\n\n";

        while (true) {
            cout << "모든 다이어리에 사용할 비밀키를 설정하세요: ";
            getline(cin, key);

            if (key == "") {
                cout << "비밀키는 비워둘 수 없습니다.\n";
                continue;
            }

            if (key.length() < 6) {
                cout << "비밀키는 6자 이상이어야 합니다.\n";
                continue;
            }

            if (!ContainsOnlyAllowedCharacters(key)) {
                cout << "영문 대소문자, 숫자, 기호만 사용할 수 있습니다. 공백과 한글은 입력할 수 없습니다.\n";
                continue;
            }

            if (CalculateVerifier(key) == login_password_verifier) {
                cout << "로그인 비밀번호와 다른 값으로 설정하세요.\n";
                continue;
            }

            cout << "비밀키를 한 번 더 입력하세요: ";
            getline(cin, confirm_key);

            if (key == confirm_key) {
                diary_secret_key = key;
                diary_key_verifier = CalculateVerifier(key);
                cout << "공통 다이어리 비밀키 설정이 완료되었습니다.\n";
                return true;
            }

            cout << "두 비밀키가 일치하지 않습니다. 다시 설정하세요.\n";
        }
    }

    // 설정된 공통 비밀키를 현재 실행에서 확인하고 새 다이어리 작성에 사용함
    bool EnsureDiarySecretKeyForSession(SecurityLogger& security_log) {
        if (diary_secret_key != "") {
            return true;
        }

        if (diary_key_verifier == "") {
            cout << "다이어리 비밀키 검증 정보가 없습니다. 초기 설정을 확인하세요.\n";
            return false;
        }

        string input_key;

        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            cout << "다이어리 공통 비밀키를 입력하세요: ";
            getline(cin, input_key);

            if (CalculateVerifier(input_key) == diary_key_verifier) {
                diary_secret_key = input_key;
                security_log.Record("다이어리 비밀키 확인", "성공",
                                    0, attempt, MAX_ATTEMPTS);
                cout << "다이어리 비밀키가 확인되었습니다.\n";
                return true;
            }

            security_log.Record("다이어리 비밀키 확인", "실패",
                                0, attempt, MAX_ATTEMPTS);
            cout << "비밀키가 틀렸습니다. 남은 횟수: "
                 << MAX_ATTEMPTS - attempt << "회\n";
        }

        cout << "비밀키 확인에 실패했습니다. 다이어리 작성을 취소합니다.\n";
        security_log.Record("다이어리 비밀키 확인", "5회 실패로 작성 차단",
                            0, MAX_ATTEMPTS, MAX_ATTEMPTS);
        return false;
    }

    // 현재 실행에서 확인한 공통 비밀키를 반환함
    string GetDiarySecretKey() const {
        return diary_secret_key;
    }

    // 최초 설정 흐름에서 필요한 항목을 정해진 순서로 입력받고 설정 파일에 저장함
    bool SetupInitialSettings() {
        // 각 설정이 이미 준비되었는지 확인해 초기 설정을 다시 진행할지 결정함
        bool needs_login_password = (login_password_verifier == "");
        bool needs_security_answer = (question_number < 1 || question_number > 5 || security_answer_verifier == "");
        bool needs_master_key = (master_key_verifier == "");
        bool needs_diary_secret_key = (diary_key_verifier == "");

        // 네 가지 설정이 모두 존재하면 초기 설정 화면을 건너뜀
        if (!needs_login_password && !needs_security_answer &&
            !needs_master_key && !needs_diary_secret_key) {
            // 예전 설정 파일을 불러온 경우 검증값 형식으로 한 번 저장해 원문을 지움
            if (settings_need_migration) {
                return SaveSettings();
            }
            return true;
        }

        // 초기 설정의 시작을 알리고 필요한 설정을 순서대로 진행함
        cout << "\n=== 초기 설정 단계 ===\n";
        cout << "다이어리 사용에 필요한 항목을 순서대로 설정합니다.\n";
        cout << "이미 설정된 항목은 건너뜁니다.\n";

        // 1번 단계에서 다이어리에 로그인할 때 사용할 비밀번호를 설정함
        if (needs_login_password) {
            cout << "\n1. 로그인 비밀번호를 설정하세요.\n";
            cout << "   다이어리에 로그인할 때 사용됩니다.\n";
            if (!SetLoginPassword()) {
                return false;
            }
        }

        // 2번 단계에서 질문을 고르고 로그인 비밀번호를 5회 틀렸을 때 사용할 답변을 설정함
        if (needs_security_answer) {
            cout << "\n2. 본인 확인 질문과 답변을 설정하세요.\n";
            cout << "   로그인 비밀번호를 5회 틀렸을 때 사용됩니다.\n";
            if (!SetSecurityQuestionAndAnswer()) {
                return false;
            }
        }

        // 3번 단계에서 잠긴 다이어리를 확인하고 복구할 때 사용할 마스터키를 설정함
        if (needs_master_key) {
            cout << "\n3. 마스터키를 설정하세요.\n";
            cout << "   잠긴 다이어리를 확인하거나 복구할 때 사용됩니다.\n";
            if (!SetMasterKey()) {
                return false;
            }
        }

        // 4번 단계에서 메모 본문을 암호화하고 읽을 때 사용할 공통 비밀키를 설정함
        if (needs_diary_secret_key) {
            cout << "\n4. 다이어리 비밀키를 설정하세요.\n";
            cout << "   메모 본문을 암호화하고 읽을 때 사용됩니다.\n";
            if (!SetDiarySecretKey()) {
                return false;
            }
        }

        // 설정한 네 항목을 설정 파일에 저장함
        return SaveSettings();
    }

    // 입력한 공통 비밀키가 초기 설정 때 저장한 검증값과 맞는지 확인함
    bool CheckDiarySecretKey(const string& input_key) const {
        if (diary_key_verifier == "") {
            return false;
        }
        return CalculateVerifier(input_key) == diary_key_verifier;
    }

    // 입력한 마스터키가 저장된 값과 같은지 확인함
    bool CheckMasterKey(const string& input_key) const {
        return CalculateVerifier(input_key) == master_key_verifier;
    }

    // 로그인 비밀번호의 검증값을 이용해 계정별 다이어리 파일 이름을 만듦
    string GetDiaryFileName() const {
        return "diary_" + login_password_verifier + ".txt";
    }

    // 전달된 문자열이 저장된 로그인 비밀번호와 같은지 확인함
    bool CheckLoginPassword(const string& input) const {
        return CalculateVerifier(input) == login_password_verifier;
    }

    // 로그인 비밀번호와 본인 확인 절차를 실행하고 각 시도를 로그에 기록함
    bool Login(SecurityLogger& security_log) const {
        cout << "\n=== 로그인 ===\n";

        if (EnterPassword("로그인 비밀번호를 입력하세요: ",
                          security_log, "로그인 비밀번호")) {
            return true;
        }

        cout << "\n비밀번호 입력 5회 실패. 본인 확인을 진행합니다.\n";
        if (!VerifySecurityAnswer(security_log)) {
            cout << "본인 확인 5회 실패로 다이어리 접근을 차단합니다.\n";
            security_log.Record("로그인 접근", "본인 확인 실패로 차단",
                                0, MAX_ATTEMPTS, MAX_ATTEMPTS);
            return false;
        }

        cout << "본인 확인에 성공했습니다. 비밀번호 입력 기회를 다시 제공합니다.\n";
        if (!EnterPassword("로그인 비밀번호를 다시 입력하세요: ",
                           security_log, "로그인 비밀번호 재입력")) {
            cout << "비밀번호 재입력 5회 실패로 다이어리 접근을 차단합니다.\n";
            security_log.Record("로그인 접근", "재입력 실패로 차단",
                                0, MAX_ATTEMPTS, MAX_ATTEMPTS);
            return false;
        }

        return true;
    }


};

// 문자열의 한 바이트 값을 0부터 255 사이 숫자로 바꿔 계산에 사용함
int GetByteValue(char character) {
    int value = character;
    if (value < 0) {
        value += 256;
    }
    return value;
}

// 16진수 한 글자를 숫자로 바꾸고 허용되지 않은 문자는 -1로 표시함
int GetHexValue(char character) {
    if (character >= '0' && character <= '9') {
        return character - '0';
    }
    if (character >= 'A' && character <= 'F') {
        return character - 'A' + 10;
    }
    if (character >= 'a' && character <= 'f') {
        return character - 'a' + 10;
    }
    return -1;
}

// 공통 비밀키와 논스에 따른 학습용 계산으로 본문을 16진수 암호문으로 바꿈
// 논스는 비밀키가 아니며 복호화에 다시 사용할 수 있도록 암호문과 함께 저장함
string EncryptContent(const string& plain_content, const string& secret_key, int nonce) {
    const string hex_digits = "0123456789ABCDEF";
    string encrypted_text;

    if (secret_key == "") {
        return encrypted_text;
    }

    int nonce_state = nonce;

    for (int i = 0; i < plain_content.length(); i++) {
        int key_value = GetByteValue(secret_key[i % secret_key.length()]);
        int plain_value = GetByteValue(plain_content[i]);

        // 논스와 키의 글자값을 차례대로 섞어 현재 글자에 사용할 이동값을 만듦
        nonce_state = (nonce_state * 31 + key_value + i) % 1000003;
        int shift = (key_value + nonce_state + i) % 256;
        int encrypted_value = (plain_value + shift) % 256;

        // 암호문 바이트를 16진수 두 글자로 기록해 파일 줄이 깨지지 않게 함
        encrypted_text += hex_digits[encrypted_value / 16];
        encrypted_text += hex_digits[encrypted_value % 16];
    }

    return encrypted_text;
}

// 같은 논스와 비밀키를 이용해 16진수 암호문을 본문으로 되돌림
bool DecryptContent(const string& encrypted_text, const string& secret_key,
                    int nonce, string& plain_content) {
    plain_content = "";

    if (secret_key == "" || encrypted_text.length() % 2 != 0) {
        return false;
    }

    int nonce_state = nonce;
    int text_length = encrypted_text.length() / 2;

    for (int i = 0; i < text_length; i++) {
        int high_value = GetHexValue(encrypted_text[i * 2]);
        int low_value = GetHexValue(encrypted_text[i * 2 + 1]);

        if (high_value < 0 || low_value < 0) {
            return false;
        }

        int encrypted_value = high_value * 16 + low_value;
        int key_value = GetByteValue(secret_key[i % secret_key.length()]);

        // 암호화 때와 같은 순서로 논스 상태와 이동값을 다시 계산함
        nonce_state = (nonce_state * 31 + key_value + i) % 1000003;
        int shift = (key_value + nonce_state + i) % 256;
        int plain_value = encrypted_value - shift;

        if (plain_value < 0) {
            plain_value += 256;
        }

        // 128 이상인 바이트를 char 범위 안의 값으로 바꾸어 원래 문자열에 붙임
        char plain_character;
        if (plain_value > 127) {
            plain_character = plain_value - 256;
        } else {
            plain_character = plain_value;
        }
        plain_content += plain_character;
    }

    return true;
}

// 다이어리 항목 하나의 식별 정보와 암호화된 본문을 보관하는 클래스임
class DiaryEntry {
private:
    // 다이어리 항목을 구분하는 번호를 보관함
    int entry_number;
    // 목록에 표시할 제목을 보관함
    string title;
    // 파일에 저장할 16진수 암호문을 보관함
    string encrypted_content;
    // 복호화에 필요한 항목별 논스를 보관함
    int nonce;
    // 항목이 잠긴 상태인지 보관함
    bool locked;

public:
    // 전달받은 정보를 멤버 변수에 저장하고 항목 상태를 초기화함
    DiaryEntry(int number, const string& entry_title,
               const string& encrypted_text, int entry_nonce, bool is_locked)
        : entry_number(number), title(entry_title),
          encrypted_content(encrypted_text), nonce(entry_nonce), locked(is_locked) {}

    // 목록과 파일 저장에 필요한 항목 번호를 반환함
    int GetEntryNumber() const {
        return entry_number;
    }

    // 목록에 표시할 제목을 반환함
    string GetTitle() const {
        return title;
    }

    // 복호화 전 암호문을 반환함
    string GetEncryptedContent() const {
        return encrypted_content;
    }

    // 복호화에 사용할 논스를 반환함
    int GetNonce() const {
        return nonce;
    }

    // 목록에서 표시할 잠금 상태를 반환함
    bool IsLocked() const {
        return locked;
    }

    // 비밀키 입력 실패 횟수에 따라 항목 상태를 변경함
    void SetLocked(bool is_locked) {
        locked = is_locked;
    }
};

// 여러 다이어리 항목을 저장·조회하고 잠금·복구·삭제를 처리하는 클래스임
class DiaryManager {
private:
    // 다이어리 객체를 순서대로 보관함
    vector<DiaryEntry> entries;
    // 로그인 설정과 공통 비밀키 확인을 담당하는 객체를 참조함
    LoginManager& login_manager;
    // 이벤트를 보안 로그 파일에 기록하는 객체를 참조함
    SecurityLogger& security_log;
    // 새 항목에 부여할 다음 번호를 보관함
    int next_entry_number;
    // 로그인 비밀번호에 따라 정해진 다이어리 파일 이름을 보관함
    string diary_file;

    // 저장 파일의 항목을 vector로 불러오고 다음 번호를 이어서 설정함
    void LoadDiaries() {
        ifstream input_file(diary_file);
        if (!input_file.is_open()) {
            return;
        }

        int saved_number;
        int saved_nonce;
        int saved_locked;
        string saved_title;
        string saved_ciphertext;

        // 파일에서 번호, 제목, 논스, 암호문, 잠금 상태 순서로 읽음
        bool file_format_error = false;
        while (true) {
            if (!(input_file >> saved_number)) {
                // 정상적으로 파일 끝에 도달한 경우와 잘못된 번호를 읽은 경우를 구분함
                if (!input_file.eof() || input_file.bad()) {
                    file_format_error = true;
                }
                break;
            }

            if (saved_number <= 0 || saved_number == numeric_limits<int>::max()) {
                file_format_error = true;
                break;
            }

            input_file.ignore();
            if (!getline(input_file, saved_title)) {
                file_format_error = true;
                break;
            }
            if (!(input_file >> saved_nonce) || saved_nonce <= 0) {
                file_format_error = true;
                break;
            }
            input_file.ignore();
            if (!getline(input_file, saved_ciphertext) || saved_ciphertext == "") {
                file_format_error = true;
                break;
            }
            if (!(input_file >> saved_locked) ||
                (saved_locked != 0 && saved_locked != 1)) {
                file_format_error = true;
                break;
            }
            input_file.ignore();

            if (saved_title == "") {
                file_format_error = true;
                break;
            }

            entries.push_back(DiaryEntry(saved_number, saved_title,
                                         saved_ciphertext, saved_nonce,
                                         saved_locked == 1));
            if (saved_number >= next_entry_number) {
                next_entry_number = saved_number + 1;
            }
        }

        if (file_format_error) {
            cout << "다이어리 파일 형식이 올바르지 않습니다. 읽을 수 있는 항목까지만 불러왔습니다.\n";
            security_log.Record("다이어리 불러오기", "파일 형식 오류");
        }

        if (!entries.empty()) {
            cout << entries.size() << "개의 저장된 다이어리를 불러왔습니다.\n";
        }
    }

    // vector에 있는 항목 전체를 정해진 줄 순서로 파일에 저장함
    bool SaveDiaries() const {
        ofstream output_file(diary_file);
        if (!output_file.is_open()) {
            cout << "다이어리 파일을 열 수 없습니다.\n";
            return false;
        }

        for (int i = 0; i < entries.size(); i++) {
            output_file << entries[i].GetEntryNumber() << '\n';
            output_file << entries[i].GetTitle() << '\n';
            output_file << entries[i].GetNonce() << '\n';
            output_file << entries[i].GetEncryptedContent() << '\n';
            output_file << (entries[i].IsLocked() ? 1 : 0) << '\n';
        }

        // 버퍼의 내용까지 디스크에 기록되도록 파일을 닫은 뒤 결과를 확인함
        output_file.close();
        if (!output_file) {
            cout << "다이어리 정보를 저장하지 못했습니다.\n";
            return false;
        }
        return true;
    }

    // 문자열 번호를 검사하고 숫자로 바꾸며 범위 오류 예외를 처리함
    bool ConvertToNumber(const string& text, int& number) const {
        if (text == "") {
            return false;
        }

        // 메뉴 입력은 숫자로만 이루어졌는지 먼저 확인함
        for (string::size_type i = 0; i < text.length(); i++) {
            if (text[i] < '0' || text[i] > '9') {
                return false;
            }
        }

        try {
            string::size_type converted_length = 0;
            int converted_number = stoi(text, &converted_length);

            if (converted_length != text.length() || converted_number <= 0) {
                return false;
            }

            number = converted_number;
            return true;
        } catch (const invalid_argument&) {
            return false;
        } catch (const out_of_range&) {
            return false;
        }
    }

    // 항목 번호에 해당하는 vector 위치를 찾아 반환하고 없으면 -1을 반환함
    int FindEntryIndex(int number) const {
        for (int i = 0; i < entries.size(); i++) {
            if (entries[i].GetEntryNumber() == number) {
                return i;
            }
        }
        return -1;
    }

    // rand가 만드는 의사난수를 만들고 현재 다이어리 목록과 값이 겹치면 다시 뽑음
    // rand는 보안용 난수 생성기가 아니며 이 프로젝트의 논스는 학습용으로 사용함
    // 논스는 암호문 변환을 다르게 하는 공개값이며 비밀키 역할을 하지 않음
    int GenerateNonce() const {
        int nonce = rand() % 1000000 + 1;
        bool duplicate = true;

        while (duplicate) {
            duplicate = false;
            for (int i = 0; i < entries.size(); i++) {
                if (entries[i].GetNonce() == nonce) {
                    duplicate = true;
                    nonce = rand() % 1000000 + 1;
                    break;
                }
            }
        }
        return nonce;
    }

    // 마스터키를 최대 세 번 확인하고 모든 입력 결과를 로그에 남김
    bool ConfirmMasterKey(const string& action, int entry_number) {
        string input_key;

        for (int attempt = 1; attempt <= MAX_MASTER_ATTEMPTS; attempt++) {
            cout << "마스터키를 입력하세요: ";
            getline(cin, input_key);

            if (login_manager.CheckMasterKey(input_key)) {
                security_log.Record(action, "마스터키 성공", entry_number,
                                    attempt, MAX_MASTER_ATTEMPTS);
                return true;
            }

            security_log.Record(action, "마스터키 실패", entry_number,
                                attempt, MAX_MASTER_ATTEMPTS);
            cout << "마스터키가 틀렸습니다. 남은 횟수: "
                 << MAX_MASTER_ATTEMPTS - attempt << "회\n";
        }

        security_log.Record(action, "접근 차단", entry_number,
                            MAX_MASTER_ATTEMPTS, MAX_MASTER_ATTEMPTS);
        return false;
    }

    // 번호·제목·상태를 표시하고 일반 항목만 열람하도록 안내함
    void ShowDiaryList() const {
        if (entries.empty()) {
            cout << "작성된 다이어리가 없습니다.\n";
            return;
        }

        cout << "\n번호\t제목\t\t상태\n";
        for (int i = 0; i < entries.size(); i++) {
            cout << entries[i].GetEntryNumber() << "\t"
                 << entries[i].GetTitle() << "\t\t"
                 << (entries[i].IsLocked() ? "잠김" : "일반") << '\n';
        }
    }

    // 제목과 본문을 입력받아 논스 암호문을 만들고 vector와 파일에 저장함
    void AddDiary() {
        string title;
        string content;

        if (next_entry_number >= numeric_limits<int>::max()) {
            cout << "다이어리 번호가 정수 범위에 도달해 새 항목을 만들 수 없습니다.\n";
            security_log.Record("다이어리 작성", "항목 번호 범위 초과");
            return;
        }

        if (!login_manager.EnsureDiarySecretKeyForSession(security_log)) {
            return;
        }

        while (true) {
            cout << "다이어리 제목을 입력하세요: ";
            getline(cin, title);
            if (title != "") break;
            cout << "제목은 비워둘 수 없습니다.\n";
        }

        while (true) {
            cout << "다이어리 본문을 입력하세요: ";
            getline(cin, content);
            if (content != "") break;
            cout << "본문은 비워둘 수 없습니다.\n";
        }

        int nonce = GenerateNonce();
        string encrypted_content = EncryptContent(
            content, login_manager.GetDiarySecretKey(), nonce);

        entries.push_back(DiaryEntry(next_entry_number, title,
                                     encrypted_content, nonce, false));

        if (!SaveDiaries()) {
            entries.pop_back();
            security_log.Record("다이어리 작성", "저장 실패", next_entry_number);
            return;
        }

        security_log.Record("다이어리 작성", "성공", next_entry_number);
        cout << "다이어리 항목을 암호화해 저장했습니다. 번호: "
             << next_entry_number << '\n';
        next_entry_number++;
    }

    // 일반 항목의 암호문을 보여주고 공통 비밀키를 최대 다섯 번 확인함
    void OpenDiary() {
        if (entries.empty()) {
            cout << "작성된 다이어리가 없습니다.\n";
            return;
        }

        ShowDiaryList();
        string input_number;
        int entry_number;
        cout << "열람할 다이어리 번호를 입력하세요: ";
        getline(cin, input_number);

        if (!ConvertToNumber(input_number, entry_number)) {
            cout << "올바른 번호를 입력하세요.\n";
            security_log.Record("다이어리 선택", "잘못된 번호");
            return;
        }

        int index = FindEntryIndex(entry_number);
        if (index < 0) {
            cout << "해당 번호의 다이어리가 없습니다.\n";
            security_log.Record("다이어리 선택", "항목 없음", entry_number);
            return;
        }

        if (entries[index].IsLocked()) {
            cout << "잠긴 다이어리입니다. 마스터키로 복구한 뒤 열람하세요.\n";
            security_log.Record("다이어리 열람", "잠금 상태", entry_number);
            return;
        }

        cout << "\n제목: " << entries[index].GetTitle() << '\n';
        cout << "암호문: " << entries[index].GetEncryptedContent() << '\n';
        cout << "논스: " << entries[index].GetNonce() << '\n';

        string input_key;
        string plain_content;
        for (int attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
            cout << "다이어리 비밀키를 입력하세요: ";
            getline(cin, input_key);

            if (login_manager.CheckDiarySecretKey(input_key)) {
                security_log.Record("다이어리 비밀키", "성공", entry_number,
                                    attempt, MAX_ATTEMPTS);
                if (DecryptContent(entries[index].GetEncryptedContent(),
                                   input_key, entries[index].GetNonce(),
                                   plain_content)) {
                    cout << "\n[복호화된 본문]\n" << plain_content << '\n';
                    security_log.Record("다이어리 복호화", "성공", entry_number,
                                        attempt, MAX_ATTEMPTS);
                    return;
                }

                cout << "암호문 형식이 올바르지 않아 복호화하지 못했습니다.\n";
                security_log.Record("다이어리 복호화", "암호문 오류", entry_number);
                return;
            }

            security_log.Record("다이어리 비밀키", "실패", entry_number,
                                attempt, MAX_ATTEMPTS);
            cout << "비밀키가 틀렸습니다. 남은 횟수: "
                 << MAX_ATTEMPTS - attempt << "회\n";
        }

        entries[index].SetLocked(true);
        if (SaveDiaries()) {
            cout << "비밀키 입력 5회 실패로 항목을 잠금 보관소로 옮겼습니다.\n";
            security_log.Record("다이어리 잠금", "성공", entry_number);
        } else {
            entries[index].SetLocked(false);
            cout << "항목 상태를 저장하지 못해 잠금 처리를 취소했습니다.\n";
            security_log.Record("다이어리 잠금", "저장 실패", entry_number);
        }
    }

    // 마스터키를 확인한 뒤 잠긴 다이어리 목록을 표시함
    bool ShowLockedDiariesAfterMasterKey() {
        bool has_locked = false;
        for (int i = 0; i < entries.size(); i++) {
            if (entries[i].IsLocked()) {
                has_locked = true;
            }
        }

        if (!has_locked) {
            cout << "잠긴 다이어리가 없습니다.\n";
            return false;
        }

        if (!ConfirmMasterKey("잠긴 항목 조회", 0)) {
            cout << "마스터키 확인에 실패해 잠긴 항목을 표시하지 않습니다.\n";
            return false;
        }

        cout << "\n[잠긴 다이어리 목록]\n";
        for (int i = 0; i < entries.size(); i++) {
            if (entries[i].IsLocked()) {
                cout << entries[i].GetEntryNumber() << "\t"
                     << entries[i].GetTitle() << "\t잠김\n";
            }
        }
        return true;
    }

    // 마스터키로 잠긴 항목을 확인하고 일반 상태로 복구함
    void RecoverDiary() {
        if (!ShowLockedDiariesAfterMasterKey()) {
            return;
        }

        string input_number;
        int entry_number;
        cout << "복구할 다이어리 번호를 입력하세요: ";
        getline(cin, input_number);

        if (!ConvertToNumber(input_number, entry_number)) {
            cout << "올바른 번호를 입력하세요.\n";
            security_log.Record("다이어리 복구", "잘못된 번호");
            return;
        }

        int index = FindEntryIndex(entry_number);
        if (index < 0 || !entries[index].IsLocked()) {
            cout << "잠긴 상태의 해당 다이어리가 없습니다.\n";
            security_log.Record("다이어리 복구", "항목 없음", entry_number);
            return;
        }

        entries[index].SetLocked(false);
        if (!SaveDiaries()) {
            entries[index].SetLocked(true);
            security_log.Record("다이어리 복구", "저장 실패", entry_number);
            return;
        }

        cout << "다이어리를 일반 상태로 복구했습니다. 비밀키 입력 후 열람할 수 있습니다.\n";
        security_log.Record("다이어리 복구", "성공", entry_number);
    }

    // 선택한 항목을 확인하고 마스터키를 통과한 경우 파일에서도 삭제함
    void DeleteDiary() {
        if (entries.empty()) {
            cout << "삭제할 다이어리가 없습니다.\n";
            return;
        }

        ShowDiaryList();
        string input_number;
        int entry_number;
        cout << "삭제할 다이어리 번호를 입력하세요: ";
        getline(cin, input_number);

        if (!ConvertToNumber(input_number, entry_number)) {
            cout << "올바른 번호를 입력하세요.\n";
            security_log.Record("다이어리 삭제", "잘못된 번호");
            return;
        }

        int index = FindEntryIndex(entry_number);
        if (index < 0) {
            cout << "해당 번호의 다이어리가 없습니다.\n";
            security_log.Record("다이어리 삭제", "항목 없음", entry_number);
            return;
        }

        string answer;
        cout << "정말 삭제할까요? 삭제한 다이어리는 복구가 불가능하며 해당 다이어리 번호 또한 다시 사용할 수 없습니다. (y/n): ";
        getline(cin, answer);
        if (answer != "y" && answer != "Y") {
            cout << "삭제를 취소했습니다.\n";
            security_log.Record("다이어리 삭제", "취소", entry_number);
            return;
        }

        if (!ConfirmMasterKey("다이어리 삭제", entry_number)) {
            cout << "마스터키 확인에 실패해 삭제하지 않았습니다.\n";
            return;
        }

        vector<DiaryEntry> previous_entries = entries;
        // vector의 erase가 선택한 항목을 제거하고 뒤의 항목을 앞으로 이동시킴
        entries.erase(entries.begin() + index);

        if (!SaveDiaries()) {
            entries = previous_entries;
            security_log.Record("다이어리 삭제", "저장 실패", entry_number);
            return;
        }

        cout << "다이어리를 삭제했습니다.\n";
        security_log.Record("다이어리 삭제", "성공", entry_number);
    }

public:
    // 로그인 관리자와 보안 로그를 참조하고 저장된 다이어리를 불러옴
    DiaryManager(LoginManager& manager, SecurityLogger& logger)
        : login_manager(manager), security_log(logger), next_entry_number(1),
          diary_file(manager.GetDiaryFileName()) {
        LoadDiaries();
    }

    // 메뉴를 반복해서 표시하고 사용자의 선택에 맞는 기능을 실행함
    void RunMenu() {
        string choice;

        while (true) {
            cout << "\n=== 보안 다이어리 메뉴 ===\n";
            cout << "1. 다이어리 목록 보기\n";
            cout << "2. 다이어리 열람 및 복호화\n";
            cout << "3. 잠긴 다이어리 조회 및 복구\n";
            cout << "4. 다이어리 삭제\n";
            cout << "5. 보안 로그 조회\n";
            cout << "+. 새 다이어리 작성\n";
            cout << "0. 종료\n";
            cout << "선택: ";
            getline(cin, choice);

            if (choice == "1") {
                ShowDiaryList();
            } else if (choice == "2") {
                OpenDiary();
            } else if (choice == "3") {
                RecoverDiary();
            } else if (choice == "4") {
                DeleteDiary();
            } else if (choice == "5") {
                security_log.ShowLogs();
            } else if (choice == "+") {
                AddDiary();
            } else if (choice == "0") {
                cout << "프로그램을 종료합니다.\n";
                return;
            } else {
                cout << "올바른 메뉴 번호를 입력하세요.\n";
            }
        }
    }
};

int main() {
    // rand 함수의 초기값으로 현재 시간을 사용함
    srand(time(0));

    // 로그인, 로그 기록, 다이어리 항목 관리를 맡을 객체를 준비함
    SecurityLogger security_log;
    LoginManager login_manager;

    // 기존 초기 설정 정보를 파일에서 불러옴
    if (login_manager.LoadSettings()) {
        cout << "저장된 설정을 불러왔습니다.\n";
    }

    // 처음 실행했거나 설정이 빠진 경우 초기 설정을 진행함
    if (!login_manager.SetupInitialSettings()) {
        return 1;
    }

    cout << "초기 설정 확인이 완료되었습니다.\n";

    // 로그인에 성공한 경우에만 다이어리 관리 메뉴에 들어감
    if (login_manager.Login(security_log)) {
        cout << "로그인에 성공했습니다.\n";
        security_log.Record("로그인", "성공");

        DiaryManager diary_manager(login_manager, security_log);
        diary_manager.RunMenu();
    } else {
        cout << "로그인할 수 없습니다. 프로그램을 종료합니다.\n";
        security_log.Record("로그인", "실패");
    }

    return 0;
}
